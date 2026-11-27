---
name: kangal-build-module
description: Orchestrate one Kangal module from bounded intake through research, implementation, tests, live validation, documentation, and /kangal-review.
---

# Build a Kangal Module

Build one module from the user's initial context and finish with a reviewed,
unstaged local diff. This skill orchestrates the existing module skills; it
does not replace their contracts or duplicate `/kangal-review`.

## Preconditions and Invariants

Assume this skill is invoked from the Kangal repository root on a relevant
macOS workstation. The repository's skills, agents, references, and commands
are available.

Preserve these invariants throughout the run:

- Build exactly one bounded logical artifact contract. Required companion
  sources may be included when they are necessary to produce complete,
  enriched entries.
- Start implementation from current `origin/main`, except after an approved
  local-main fallback, in an isolated worktree on `feat/<module-name>`.
- Never edit the caller's checkout in place.
- Write no tracked module files before the specification gate is approved.
- Keep raw host data and live output outside the repository.
- Leave the final diff unstaged and uncommitted. Do not push or open a PR unless
  the user explicitly asks later.
- Use `/kangal-review` as the only public pre-PR and final review gate.

Artifact schemas: [research contract](../../references/kangal-build-module-research.md).
Authoring standard: [module conventions](../../references/kangal-module-conventions.md).

## Phase 0: Intake

Accept the initial input in the form the user has: a ticket key or URL, public
URL, pasted context, or direct module request.

1. Expand referenced context with the current surface's tools when needed. If
   referenced context cannot be read, ask the user to paste the relevant
   content.
2. Confirm the request identifies one bounded artifact or evidence entry type.
   A broad capability such as "collect persistence artifacts" or "collect
   browser evidence" is not sufficient.
3. Require at least one source hint: an artifact path, owning application or
   subsystem, reference link, schema or table name, command name, sanitized
   sample, or user-provided source description.
4. Derive a `snake_case` module name. Do not ask about routine branch or
   worktree naming.

Ask only for information needed to identify the bounded target and source.
Do not ask defensive questions about the repository location, macOS relevance,
or availability of Kangal runbooks.

## Phase 1: Create or Resume the Worktree

Snapshot the caller's branch, HEAD, and `git status --short`, but do not stash,
reset, switch, or otherwise mutate that checkout.

Refresh the base:

```bash
git fetch origin \
  +refs/heads/main:refs/remotes/origin/main
base_ref=origin/main
```

If the fetch fails, stop and ask whether the user accepts the local `main` ref.
Use it only after confirming the ref exists, then set `base_ref=main`. If the
user declines or local `main` does not exist, stop. Never select a possibly
stale local base silently.

Use branch `feat/<module-name>`. Before creating it, inspect `git worktree list
--porcelain` and the local branch ref:

- If the current workspace is already that dedicated worktree, reuse it.
- If the existing branch is already attached to another worktree, show its
  path, base drift, approved-spec summary, and current diff. Ask once whether to
  resume it, then reuse that path.
- If the existing branch is unattached, show its base drift and diff. Ask once
  whether to resume it. On approval, attach it without `-b`:

```bash
git worktree add ".worktrees/<module-name>" "feat/<module-name>"
```

- If the branch does not exist, use the surface's native worktree facility only
  when it can create exactly `.worktrees/<module-name>` on
  `feat/<module-name>`. When it cannot guarantee that branch and path, create
  the worktree manually from `base_ref`:

```bash
git worktree add ".worktrees/<module-name>" \
  -b "feat/<module-name>" "$base_ref"
```

If the user declines either resume path, stop without changing the existing
branch or worktree.

If worktree creation fails, stop and give the user the exact failed operation
and recovery command. Do not offer in-place implementation.

Continue the run inside the dedicated worktree. Record its worktree identity as
`.` rather than an absolute path. Create its ignored `.kangal/` directory with
owner-only permissions and write `.kangal/preflight.md` using the shared
contract. Record the base commit, branch, caller checkout status, and initial
worktree status.

## Phase 2: Research

Research starts only after intake and worktree isolation succeed.

1. Inspect current Kangal modules and nearby patterns for overlap, the closest
   source type, expected category, package placement, registry wiring, and
   comparison opportunities.
2. Always perform both research roles:
   - delegate external/source research to
     [`kangal-artifact-researcher`](../../agents/kangal-artifact-researcher.md);
   - delegate local feasibility research to
     [`kangal-host-inspector`](../../agents/kangal-host-inspector.md). First
     create the run's session directory
     ([Live Evidence and Privileged Runs](#live-evidence-and-privileged-runs))
     and, for a SQLite artifact, copy the database and each present sidecar
     into it by the
     [live-test copy rule](../kangal-live-test-module/SKILL.md#tools-and-commands-by-artifact-type);
     pass the directory and the copy's path. The inspector never opens a live
     database; without a copy (the check fails, or access is missing), it
     records the schema as unobserved, with a ledger entry.
3. Launch both helpers in parallel when delegation is available. If it is not,
   perform both roles inline from the shared contract without asking the user
   for permission.
4. Validate each returned brief against the shared contract. If either
   delegated role fails to launch, fails during research, or returns an
   incomplete brief, perform that role inline without asking the user for
   permission. Do not draft the specification until both roles have valid
   outputs.
5. Merge their returned briefs into:
   - `.kangal/research-brief.md`
   - `.kangal/host-inspection.md`
   - `.kangal/question-ledger.md`
   - `.kangal/module-spec.draft.md`

The helper outputs and saved files must be sanitized. Do not place raw artifact
contents, real usernames, hostnames, private paths, tokens, browser or shell
history, or other host evidence under the repository.

Treat source existence, schema uncertainty, existing-module overlap, and
unsupported requested fields as product questions. Do not guess them through.
Local absence or access denial is residual risk, not proof that the source does
not exist.

## Gate 1: Approve the Module Specification

Present the draft specification and resolve the question ledger before editing
tracked repository files.

### Strategy comparison

Treat implementations of one source strategy as variants. Show every materially
distinct credible option that answers the approved forensic need; do not impose
an option count. If an option answers a different need, return to scope
clarification rather than comparing it.

Always present at least one concise option card. When exactly one credible
strategy answers the need, present exactly one card and do not manufacture an
alternative from interchangeable variants. When credible strategies materially
differ in analyst-visible evidence, enrichment or interpretation, residual
evidence risk, privilege/deployment, portability, or delivery cost, present one
comparable card for every materially distinct strategy.

Make this comparison one blocking question in the specification interview.
Prepare the cards below as that question's options; do not present them before
the interview or repeat them elsewhere.

For every option card, use this exact order:

1. `What you receive`: record kinds and the important evidence each contains.
2. `How Kangal enriches the records`: joins, decoding, formatting,
   classification, or contextual fields that materially change analyst value.
3. `What this helps you determine`: source-supported forensic questions or
   conclusions. Each conclusion names its supporting evidence IDs and any
   enrichment required to reach it. When human intent or actor attribution is
   not proven, state what the source recorded and what actor attribution remains
   unproven. Do not overstate intent, attribution, completeness, or causality.
4. `What could still be missed or misleading`: residual limitations after
   planned safeguards. Always surface evidence-loss and misleading-evidence
   risks.
5. `Delivery cost: Low|Medium|High|Very high — <reasons>`: concrete
   implementation, validation, operational, or maintenance work. Do not guess
   time or size.
6. `Evidence`: concise evidence-ID bullets containing claim, confidence, and
   citation. Keep detailed provenance in the Research Brief.

After the card or cards, give one recommendation tied to the approved forensic
need. Assign a stable decision ID to every surfaced residual evidence-loss or
misleading-evidence risk and require the analyst to explicitly accept or reject
each one. Rejecting a risk rejects any strategy that retains it. Gate 1 remains
blocked while any risk is undecided or a rejection leaves no approved strategy.
Persist every decision ID and result in the approved specification, including
for single-strategy cases. Also record the selected strategy, rejected
alternatives, rationale, trade-offs, approved v1, deferred enrichment, and
specification reference.

Run specification approval as an interview, not a raw specification dump:

- Ask blocking questions first, in related batches of at most three.
- Ask the strategy decision first in its related batch. Present its fixed-order
  card or cards exactly once, followed by the recommendation and residual-risk
  decisions. Record the strategy answer and every residual-risk accept/reject
  result before continuing to any other ledger question.
- Prefer the current surface's structured question tool; use normal chat when
  it is unavailable.
- For each question, explain what was observed, cite the
  supporting evidence and confidence, explain why the question matters, and
  describe how each option changes the collector or its evidentiary meaning.
- Give concrete options and a recommended choice when evidence supports one. If
  it does not, state the uncertainty instead of manufacturing a recommendation.
  For the strategy question, its single card presentation fulfills this rule;
  do not restate the options.
- Apply recorded defaults only to non-blocking questions.
- Write every answer back into the draft specification.
- Continue interviewing until every blocking question is answered.
- Stop while any blocking question remains unresolved.

### Threat, bounds, scope and contract

Before final approval, fill every slot of the specification's Identity,
Collection Contract, and "Threat, Bounds and Scope" sections
([schema](../../references/kangal-build-module-research.md#module-specification));
the review checks the code against each one:

1. **Threats.** Applicable [W1–W5](../../references/kangal-common-pitfalls.md#worst-offender-threats);
   accepted residuals get decision IDs.
2. **Bounds.** No limit on evidence; each limit is a kind BOUNDS permits, or a
   named exception with its reason.
3. **First scope.** The smallest v1; the rest is deferred.
4. **Contract.** The Collection Contract slots, including record kinds, and
   the static registry groups.

### Decision log

Append each decision to the specification's decision log when made (naming,
limits, residuals, scope).

Explicitly reject the premise when evidence shows that the source is not real
on the target platform, another module already covers the requested contract, a
requested field is absent from the source, or testable success criteria cannot
be defined.

Before you request final approval, summarize:

- the source and records Kangal will collect;
- what `event_time` represents;
- required privileges and safe-read behavior;
- what the evidence can prove, suggest, and not prove;
- remaining uncertainties and validation expectations.

After the user approves the complete draft, write
`.kangal/module-spec.approved.md` with `Status: approved`. That file is the
build contract.

Create `.kangal/workflow-owned-files.md` before any vertical-slice edit. List
every file the workflow expects to create, modify, or delete, including all
slice source and test files, imports, registry groups, full implementation
files, docs, and `mkdocs.yml` where applicable. Stop before touching a target
that already contains changes not created by this workflow. The inventory
declares ownership; it is never the authority for which files actually changed.
Apply the shared contract's Git change-set reconciliation before PoC,
validation, live evidence, review, resume, and handoff. Stop on any changed path
that is neither workflow-owned nor a verified pre-existing exclusion.

### Post-approval vertical slice

Before full implementation, build the smallest reusable vertical slice that
emits at least one representative record and validates the Gate-1-defined
must-have evidence, most important enrichment, evidence preservation, and
highest-risk forensic invariant. If it matches the approved contract, continue
automatically. If it exposes evidence loss, misleading association or
interpretation, an unavailable or unsafe source, or a material
evidence/source/scope/delivery-cost change, stop and return with a corrected
comparison; never silently switch strategies.

When the selected foundation uses native bindings, generated ABI/layout data,
multiple materially different record kinds, privileged validation, or another
costly-to-repeat foundation, run an early scoped `/kangal-review` of this slice
and its forensic invariants before completing enrichments. Fix its blocking
findings ([resolution policy](../../commands/kangal-review.md#resolution-policy))
through [`kangal-implement-fix`](../kangal-implement-fix/SKILL.md), which stops
after its fix review for an early slice. When the review has no blocking
findings, record each new finding in the fix ledger: `accepted` with its
decision ID when a user decision accepts it, otherwise `follow-up`; a finding
that matches an entry is noted on it (closure rules). When that fix
loop stops `blocked`,
stop the build there and present Gate 2 as `blocked`, stating that the
self-check and full implementation have not run. Without such a foundation,
when the slice review has no blocking findings, or once the slice's fix loop
stops without `blocked`, continue to full
implementation and the normal final review.

## Phase 3: Build and Validate

Keep the approved specification in context and follow these existing skills in
order:

1. [`kangal-implement-module`](../kangal-implement-module/SKILL.md)
2. [`kangal-test-module`](../kangal-test-module/SKILL.md)
3. [`kangal-live-test-module`](../kangal-live-test-module/SKILL.md)
4. [`kangal-document-module`](../kangal-document-module/SKILL.md)

Use each skill unchanged. Treat the approved specification as an additional
role-specific checklist, not as permission to override observed source truth or
the owning skill's repository rules.

When implementation, tests, or live validation reveal a code defect, fix its
root cause, add a test that fails before the fix, and rerun affected
validation. A change outside `docs/`, `ai-runbooks/` and `mkdocs.yml` after
the live test makes its receipt `stale`
([evidence validity](../../references/kangal-build-module-research.md#review-and-fix-handoff)):
rerun `kangal-live-test-module`, which rewrites the lines it owns; refresh
another writer's line when its content changed. A change the
[`kangal-implement-fix` Invariants](../kangal-implement-fix/SKILL.md#invariants)
reserve for the user is a specification amendment: ask the user (Prompting
Policy) and, on approval, amend the specification as those Invariants state,
without re-running Gate 1. Return to Gate 1 only when new evidence, not an
approved amendment, materially changes:

- evidence scope or companion sources;
- emitted fields or their semantics;
- `event_time` or source mapping;
- privilege or safe-read requirements;
- unsupported, partial, malformed, error, or status behavior;
- testable success criteria.

Routine implementation discoveries that preserve the approved contract do not
require another user gate.

### Live Evidence and Privileged Runs

Use exactly one mode-`0700` session directory, created with `mktemp -d` under
`/private/tmp` at the start of Phase 2 (create it here only if no recorded
session directory still exists), for all sensitive temporary material: exact private paths and
argv when retention is required, raw output, comparison exports, temporary
artifact copies, and diagnostics. Pass only its opaque basename to
`kangal-live-test-module`, which records it as the external session ID with
sanitized summaries in `.kangal/live-test-notes.md`.
Use placeholders such as `${SOURCE_PATH}`, `${KANGAL_BINARY}`, and
`${OUTPUT_DIR}` in retained commands. Do not copy raw live output or exact
private argv into `.kangal/`, and do not create additional state/evidence
trees or location maps.

Pass a run-specific output constraint to `kangal-live-test-module`: every JSON,
comparison export, converted plist, database copy, or other generated
artifact must be written under the restrictive external session directory
(except the transient `<ROOT_DIR>` of the Workflow-Built Kangal Binary run). Never use
the default relative-output paths shown in generic examples. Source artifacts
may be read safely in place when the owning skill permits it, but must not be
copied into the worktree.

If validation requires `sudo`, Full Disk Access, or another user action,
propose only a command that follows the
[Host Inspection Brief command rules](../../references/kangal-build-module-research.md#host-inspection-brief)
(the Phase 2 brief, or one built under the same rules for any other command,
such as the Phase 2 database copy or a root comparison read). Revalidate its executable, every dynamic argument,
and its output boundary immediately before rendering it for the user. After a
stdout capture, resume by inspecting the resulting file. The privileged Kangal
run itself follows
[Workflow-Built Kangal Binary](../../references/kangal-build-module-research.md#workflow-built-kangal-binary).

When a root + Full Disk Access run is impossible, the non-root run is the
partial run (below). If the root + Full Disk Access run, or that partial run,
emits only durable status/error records:

1. determine whether the cause is a code defect; fix defects before considering
   a fallback;
2. `kangal-live-test-module` records parsing completeness as `not verified`;
3. ask the user to choose further investigation, a clearly labeled synthetic
   fixture example, documentation deferral, or stopping. Log the answer in the
   specification's decision log (a standalone run with no specification gives
   it an ID such as `LT-DEC-01` and records it only in the Live-Test Notes),
   and write the Live-Test Notes "Synthetic documentation fallback" line
   (`approved` or `rejected`) and "User decision" line (its decision ID).

When the run emitted data records, write "Synthetic documentation fallback:
not needed" and "User decision: none". A synthetic documentation example is allowed only after that
run produced status/error-only output and the user explicitly approved the
fallback. Record the source of the real status/error record in the Live-Test Notes.
Label the data example as fixture-derived. Set `alpha: true` and identify the
evidence gap. The documentation template controls the examples shown on the page. Pass that approval as a
run-specific constraint to the documentation step; do not modify the existing
documentation skill or docs reviewer.

If Kangal could not run at all, stop or defer; documentation does not start.
A partial run (no root, Full Disk Access, output space, or completion) keeps
its residual risk; parsing completeness is `gaps found` when a gap was
observed, otherwise `not verified`. `kangal-live-test-module` records each
gap's cause (a code defect, or partial-run coverage) in Live-Test Notes
"Residual risk". A gap caused by a
code defect is fixed first (above). A coverage gap from the partial run stays
residual risk, and documentation uses the run's real records; the fallback
above applies only to status/error-only output.
Synthetic output cannot replace an unexecuted live test.

## Pre-review Self-check

Phase 4 starts only after this self-check passes on the current tree: the
required checks pass and no finding that would block under the
[resolution policy](../../commands/kangal-review.md#resolution-policy)
remains. It runs the checks the fix loop and the docs lane run, then a focused
self-review of the changed behavior; the final full review still applies
every review domain.

1. From the worktree root, run
   [`kangal-implement-fix` Step 4](../kangal-implement-fix/SKILL.md#step-4-local-check)
   items 1–2 on the affected packages (including `internal/registry` and
   `cmd/kangal` when changed), with the merge base as the base
   (`kangal_fix_checks` diffs that tree against the working tree; use `main`
   after an approved local-main fallback):

   ```bash
   . ai-runbooks/scripts/kangal-checks.sh
   base=$(git rev-parse "$(git merge-base origin/main HEAD)^{tree}")
   kangal_fix_checks "$base"
   ```

   Resolve every CHK hit, or record in the decision log why it is not a
   violation of its mapped rule (CHK-2: a root-owned system path or the ACQ-3
   staged copy; CHK-5: a constant that is not a limit, a limit at its BOUNDS
   row's value, or one the specification's Limits table declares). Any other
   limit outside BOUNDS is a specification amendment (Phase 3).
2. Run the docs lane's
   [Required Validation](../../review-components/kangal-review-docs/README.md#required-validation);
   a missing `mkdocs` is residual risk.
3. Self-review each behavior the diff adds or changes against the rules it
   touches, not every review domain: for example, a parsing change against
   raw evidence, failure handling, bounds and its tests. The rules live in the
   [conventions](../../references/kangal-module-conventions.md), the
   [pitfalls checklist](../../references/kangal-common-pitfalls.md), the
   [forensic principles](../../agents/kangal-forensic-completeness-reviewer.md#the-forensic-principles),
   for Go mechanics the owning Go reviewer's sections
   ([table](../../agents/go-code-reviewer.md#example-agent-prompts)), and, for
   changed docs, the docs lane's
   [consistency](../../review-components/kangal-review-docs/README.md#docscode-consistency)
   and [module template compliance](../../review-components/kangal-review-docs/README.md#module-template-compliance)
   checks.
   Also check the code against every approved specification slot.

Fix each failed check, and each finding that would block under the resolution
policy, as a Phase 3 defect, then rerun the affected checks. Record every
other finding in the fix ledger: `accepted` with its decision ID when a user
decision accepts it, otherwise `follow-up`.

## Phase 4: Review Loop

After the [self-check](#pre-review-self-check) passes, invoke
[`/kangal-review`](../../commands/kangal-review.md) with the explicit
reconciled Git-derived target list, excluding only the pre-existing changes
[Git change-set reconciliation](../../references/kangal-build-module-research.md#git-change-set-reconciliation)
verifies, and the complete
sanitized
[review and fix handoff](../../references/kangal-build-module-research.md#review-and-fix-handoff).
This first full review is the handoff's initial review: capture the original
targets now, before its fixes (an early slice review does not set them; its
ledger entries carry over). The handoff carries the approved
specification, the decision log, the fix ledger (with any slice-review or
self-check entries), and the live receipts, which live in
`.kangal/live-test-notes.md`.

Pass the context artifacts to reviewers so they can validate the diff against
the approved contract, live-test result, independent comparison, and
parsing-completeness result. They are review context, not review targets. Do not
pass raw live output or add the ignored `.kangal/` files to the tracked diff.
Let the review command and its owning references define severity and checklist
policy.

When the review has blocking findings under the
[resolution policy](../../commands/kangal-review.md#resolution-policy), fix
them through [`kangal-implement-fix`](../kangal-implement-fix/SKILL.md) with
the complete [handoff](../../references/kangal-build-module-research.md#review-and-fix-handoff);
it ends with the final full `/kangal-review`, so do not rerun it here. When it
has no blocking findings, record each new finding in the fix ledger
(`accepted` with its decision ID when a user decision accepts it, otherwise
`follow-up`; a finding that matches an entry is noted on it) and go to
Gate 2.

Do not reconstruct reviewer internals inside this skill.

## Gate 2: Final Handoff

Gate 2 runs after the [self-check](#pre-review-self-check) and the review loop
end, whether the review passed or the loop stopped `blocked`, and when an
early slice's fix loop stops `blocked`
([vertical slice](#post-approval-vertical-slice)).
Reconcile and present the [review and fix handoff](../../references/kangal-build-module-research.md#review-and-fix-handoff);
classify per [Final Readiness](../../references/kangal-build-module-research.md#final-readiness),
including its fix-ledger closure rule. An approved synthetic documentation
example is an evidence limitation.

A Major or Critical finding the user accepted as a recorded risk (logged in
the decision log) does not block either state; list it under residual risks.

Do not present `review-ready` as merge approval. Human review and repository
merge policy still apply to `merge-candidate`.

Present:

- the readiness classification and its evidence;
- the workflow-owned local diff and reconciled handoff with evidence validity;
- self-check, unit, build, and live-validation results;
- parsing-completeness result;
- `/kangal-review` status;
- approved decisions and amendments;
- external session ID and whether its sensitive evidence remains available;
- residual risks, including any synthetic-example approval;
- confirmation that the diff is unstaged and uncommitted.

Preserve the worktree. Do not stage, commit, push, open a PR, or remove the
worktree without an explicit user request. Keep the external session directory
through handoff; when the run ends (Gate 2 or any earlier stop), ask once for
cleanup approval. On approval, remove the
complete session directory and report what was deleted. If it disappears before
resume, mark its live evidence unavailable.

## Resume Contract

Do not maintain a separate run-state file or completion-marker graph. Rebuild
resume context from the approved specification, the authoritative Git change
set, sanitized live-test notes, and the Host Inspection Brief's External
session ID. On resume:

1. verify that the module, branch, and worktree match the approved
   specification and expected `feat/<module-name>` identity;
2. summarize the existing branch, base drift, approved specification, current
   diff, and sanitized live-test notes;
3. confirm reuse once with the user;
4. reconcile every observed Git change against the workflow-owned inventory
   and stop on an unclassified or conflicting path;
5. verify that the implementation still satisfies the approved contract;
6. rerun cheap builds, tests, and documentation checks instead of trusting
   earlier completion;
7. reuse live-test conclusions only when the external evidence session still
   exists with its expected ownership and mode `0700`, its evidence is
   `current` under the handoff's
   [evidence-validity rule](../../references/kangal-build-module-research.md#review-and-fix-handoff),
   and the notes record whether parsing completeness was verified;
8. rerun live validation or `/kangal-review` when current evidence is missing or
   no longer relevant; and
9. infer the first unmet workflow step from those sources and continue there.

Ask the user only for decisions that these sources cannot recover. Never claim
that a prior check is current merely because the conversation remembers it.

## Prompting Policy

Prompt only for:

- insufficient artifact scope or missing referenced context;
- resuming an existing branch/worktree or resolving target-file ownership
  conflicts;
- specification approval and material amendments;
- explicit use of local `main` after a failed fetch;
- user-executed privileged validation;
- status/error-only live evidence;
- cleanup of the external session directory;
- accepted residual risk;
- the escalations of
  [`kangal-implement-fix` Step 1](../kangal-implement-fix/SKILL.md#step-1-triage-no-production-code-edits).

Do not prompt about known preconditions, helper availability before attempting
delegation, routine worktree defaults, branch naming, or standard validation
commands.
