---
name: kangal-implement-fix
description: Fix review findings on a Kangal module or runbook change through triage, root-cause analysis, a minimal fix, a failing-first test, a local check, and a fix review, before the final /kangal-review.
---

# Implement Fixes for Review Findings

Use this skill whenever findings must be fixed on a Kangal change. Findings
can come from `/kangal-review`, a PR bot, or a human reviewer. It is also the
fix step of `/kangal-build-module`. A fix is new code and gets a module
build's discipline.

Load these first, for every fix:

- the [severity contract](../../references/kangal-common-pitfalls.md#how-to-use-this-checklist)
  and the [worst-offender threats](../../references/kangal-common-pitfalls.md#worst-offender-threats);
- the approved specification `.kangal/module-spec.approved.md` when the
  change came from `/kangal-build-module`, including its threat, bounds and
  scope section and its decision log;
- the inherited [review and fix handoff](../../references/kangal-build-module-research.md#review-and-fix-handoff),
  including the original targets and live receipts. Without a build handoff,
  capture original targets at intake, except after a build's early slice
  review, which records none (the build's initial review sets them); record
  absent spec/live context explicitly.

In Step 1, read the entry or rule each finding cites in
[`kangal-module-conventions.md`](../../references/kangal-module-conventions.md)
or [`kangal-common-pitfalls.md`](../../references/kangal-common-pitfalls.md).
Before editing, also read the sections the declared surface touches: a
callback fix needs ACQ-8, OUT-4, TEST and pitfall C4 (and C1 when it adds a
seam); a docs-link fix needs the docs lane's
[Required Validation](../../review-components/kangal-review-docs/README.md#required-validation).
A Go fix always includes [CHECKS](../../references/kangal-module-conventions.md#checks-deterministic-checks),
which Step 4 runs. When the surface grows (a scope change), read what it now
touches before editing.

## Terms

- **In-delta:** code the change adds or modifies, relative to the merge base
  with `origin/main`, including uncommitted and untracked work. For a new
  module everything is in-delta; there, the diff-scoped fix review is what
  keeps each fix small.
- **`fix_base`:** the `kangal_snapshot` tree taken at triage (Step 1).
  `.kangal/fix-base` holds the current round's; every later step reads it back
  with `fix_base=$(cat .kangal/fix-base)` and diffs against it.
- **Declared surface:** the list a fix writes in the ledger before editing
  (files, fields, record kinds, counters, state, held provider data, limits,
  new parsing). The diff since `fix_base` must stay inside it and its recorded
  scope changes. A written surface is never edited; a later fix attempt on the
  same entry appends a new, numbered surface (`1: …; 2: …`).
- **Fix line:** a line that `kangal_fix_diff "$fix_base"` adds or changes.
- **Same finding:** a finding is the same as a ledger entry when it has the
  same root-cause class, or violates the same contract at the same site,
  whatever the wording. It is a return only when the entry was `fixed`;
  otherwise it re-raises the entry (closure-rule recheck, no return). A defect
  on a fix line that is not the entry's original failure is a new entry with
  `introduced_by` set to that fix's entry, even in the same root-cause class.
  A defect on an unchanged line that a fix made reachable reopens the entry it
  matches, with `introduced_by` recorded on that entry; only when no entry
  matches is it a new entry with `introduced_by`.

## Invariants

- Edit where the change's branch is checked out. Do not create a second
  checkout of that branch, and do not edit any other branch's checkout.
- Change only the declared surface and its recorded scope changes. Fix a Minor only when the fix rewrites the
  same lines anyway.
- A new mechanism, a new record kind, a limit of a kind that BOUNDS does
  not permit, a timeout other than its BOUNDS row's that no specification
  exception declares, or, when an approved specification
  exists, any emitted field it does not list (new, renamed, retyped or with a
  changed meaning) is a scope decision for the user, never a silent part of a
  fix. A limit on evidence is never a fix (BOUNDS, pitfall B7). Removing an
  existing cap on the surface is part of the fix (BOUNDS); remove its
  `_truncated` and chunk keys from the specification too. When the
  user approves and a specification exists, amend the Collection Contract (fields, record kinds) or the Limits table (limits), and the decision log.
- Replying to or resolving PR threads is a write: do it only when the user
  asks.
- Leave the result unstaged and uncommitted unless the user asks otherwise.

## The fix ledger

Record every finding in `.kangal/fix-ledger.md`. Create `.kangal/` with mode
`0700` if it does not exist; it is gitignored. One row per finding:

| Column | Content |
|---|---|
| `id` | Stable ID (`FIX-01`, …); a returning finding keeps its ID |
| `source` | Review lane, bot, reviewer, or the build self-check, plus the original reference |
| `reported` | Severity and `file:line` as reported (or as assigned in triage for an unrated finding) |
| `scenario` | The concrete failure scenario |
| `probe` | The test or command that proved or disproved it, and the result |
| `delta` | `in-delta` or `pre-existing` |
| `root_cause` | Symptom → root cause → class (all instances) → where the fix belongs |
| `decision` | `fix`, `follow-up`, `accept` (with the decision ID), `reject` (with the evidence) or `escalate` |
| `surface` | The declared surface of each fix attempt, appended and numbered (`1: …; 2: …`) |
| `introduced_by` | The fix entry whose change introduced this finding, if any |
| `returns` | How many times this finding came back after a fix |
| `status` | `open`, `unverified`, `fixed`, `follow-up`, `rejected`, `escalated`, `accepted` or `superseded` |
| `resolution` | Verification evidence, replacement obligation IDs, or the exact user risk-decision reference; include remaining uncertainty |

Closure rules (severity stays owned by the pitfalls baseline's severity
contract (Go lane: the `go-code-reviewer` rubric), and fix eligibility by the `/kangal-review`
[resolution policy](../../commands/kangal-review.md#resolution-policy)):

- `open`, `unverified`, and `escalated` (awaiting the user) are unresolved;
  every rule here and in the round limit uses this definition. Step 1's
  batched escalation sets `escalated`; the user's answer sets the next status. Missing access, an
  unavailable reproduction, or an inconclusive probe is `unverified`, not
  disproof. Record the missing evidence and next verification step.
- `fixed` requires passing verification of the original failure and its root
  cause. Step 5 sets it when the entry's failing-first test and local check
  pass and the fix review raises no objection against the entry. `rejected`
  requires recorded evidence that falsifies the premise or demonstrates that
  the cited contract or policy does not apply to this case.
- `follow-up` is a deferral allowed by the owning resolution policy, not risk
  acceptance. `accepted` requires an explicit user decision covering the exact
  current scenario and residual risk. A scope cut alone is not acceptance.
- `superseded` requires links to replacement ledger obligations and verified
  evidence that they resolve the original failure, or an evidence-backed
  rejection or exact user risk acceptance covering it. Until then keep the
  original unresolved and record the proposed replacement in `resolution`.
  A redesign name, deleted code, or a settled label is not verification.
- Recheck these conditions against current code and evidence whenever an entry
  is raised again. New reachability (record `introduced_by` on the entry) or
  invalidated evidence reopens the entry; preserve its ID and return history. An unchanged, justified pre-existing
  follow-up need not be reopened.

Write each user decision on an escalation as a row of the specification's
decision log, or, without a specification, in a "Decisions" table at the top
of the ledger, and cite it in the entry.

Record each change outside a declared surface as a row of a "Scope changes"
table in the ledger: `id` (the entry it serves), `change`, `reason`, and
`approval`. When the invariants do not make it a user scope decision,
`approval` is `self: <reason>`. A change the invariants reserve for the user
is never made before the user decides: stop that entry as soon as the need is
known (Step 2, or Step 3, 4 or 5 when found later), revert its edits from this
round, keep it `open`, skip the remaining steps for it, and escalate the
change in the next Step 1 batch. Write its row only once the user approves,
with the decision ID in `approval`; a later fix attempt then makes it. When
no entry of the round has edits left, skip Steps 3–5 and go back to Step 1
for the batched escalation. A scope change whose edit remains in the tree
marks evidence stale as Step 2 does for the surface.

## Step 1: Triage (no production-code edits)

Shell state does not persist between steps: load the helpers in every shell
that uses them with
`. "$(git rev-parse --show-toplevel)/ai-runbooks/scripts/kangal-checks.sh"`.
Take the snapshot and store it, stopping if it fails:
`fb=$(kangal_snapshot) && printf '%s\n' "$fb" > .kangal/fix-base`. Take exactly
one snapshot per triage round. The ledger is only ever edited, never
overwritten.

Then, for each finding:

1. **Rate it.** A finding without a severity (from a bot or a human) gets one
   from the severity contract in the pitfalls baseline (Go lane: the
   `go-code-reviewer` rubric).
2. **Check the delta.** Decide this before proving the finding. A finding
   outside the in-delta code is a `follow-up`, unless it is Critical or this
   change makes it reachable. Any Minor not fixed in place (Invariants) is a
   `follow-up`, whatever its delta.
3. **Prove it.** For each finding that is not a `follow-up`, write the
   smallest test or command that shows the failure on realistic input. A
   probe test written here becomes the failing-first test of Step 3 (Fix and
   test).
   Source-level proof may also establish the defect. If the available evidence
   cannot establish or falsify the scenario (for example, reproduction is
   unavailable or inconclusive), record why: a finding that would block under
   the resolution policy is `unverified`; any other is a `follow-up`. Reject
   only with closure-rule evidence, such as proof that the required input
   cannot occur under the actual source contract.
4. **Check policy.**
   - Apply the worst-offender rule in the pitfalls baseline to hostile-input
     findings.
   - A finding that a user risk acceptance covers for this exact current
     scenario is `accepted`, citing its decision ID. A finding that
     contradicts another bound or logged decision is rejected, citing that
     decision, only with evidence that the decision covers this exact current
     scenario. Otherwise treat it as a current finding. A
     rejected Critical finding still goes back to the user (Step 1 batch).
   - Recheck re-raised entries under the closure rules; a redesign keeping
     the failure is the same finding (returns continue).
5. **Find the root cause.** Write the chain: symptom → root cause → class →
   where the fix belongs.
   - The root cause is the earliest point whose change makes this finding and
     all its siblings impossible.
   - Grep for every instance of the class.
   - The fix belongs where the cause lives: one line, the class within the
     module, a shared helper or constant, or the specification or policy.
   - When the cause is a missing policy or decision, the fix is a decision,
     not code: escalate it.
6. **Guard against overreach.** When the root cause lives outside the module
   (a shared helper or another module), escalate a scope decision. Either fix
   the shared code in this change, or record a follow-up and contain the
   issue locally.
7. **Count returns.** A returning finding (see "Same finding") keeps its ID,
   `returns` increases, and a `fixed` entry goes back to `open`. On its second
   and every later return, stop and escalate. A return
   means the root cause, the policy or the approach was misjudged. Present the
   history, the root-cause chains tried, and the options: redesign, fix
   differently, or accept as a recorded risk.

Escalate in one batched question round: scope decisions (including scope
changes the invariants reserve for the user), missing policy, second and
later returns, the round limit (Step 5), `unverified` entries whose evidence
cannot be obtained, risk acceptance, and any rejection of a Critical finding,
which the user confirms.

An `unverified` entry never enters a fix round. Its only options are:
obtain the evidence (then triage it again), the user's acceptance as a
recorded risk (`accepted`), or a rejection with evidence (`rejected`).
Without one of them it stays `unverified`.

Once the escalations are answered:

- if any `open` entry is marked `fix` (the user's approval of a fix for an
  escalated entry that was not `unverified` sets `decision: fix` and
  `status: open`), go to Step 2;
- otherwise, if any entry is still unresolved, stop and present a `blocked`
  handoff ([Final Readiness](../../references/kangal-build-module-research.md#final-readiness));
  an unavailable probe is never a pass. For an early slice review, the
  `blocked` handoff returns to `/kangal-build-module`, which stops the build
  ([vertical slice](../kangal-build-module/SKILL.md#post-approval-vertical-slice));
- otherwise go to Step 6, or stop when this skill runs for an early slice
  review.

## Step 2: Fix design

For each finding marked `fix`, before editing:

- Choose the smallest change that resolves the whole class at the root cause.
- Prefer removing, containing, or reusing existing code over adding a
  mechanism.
- Use the bounds policy values, the FIELD vocabulary, and the conventions. Do
  not invent a field-name synonym. Every change the Invariants reserve for the
  user (a new mechanism or record kind, a limit of a kind that BOUNDS does
  not permit, a timeout other than its BOUNDS row's that no specification
  exception declares, an emitted field the specification lacks) follows the stop, revert and escalate rule.
- Append this round's declared surface to the entry's `surface` cell.
- Mark the checks the surface touches `stale`, and every live receipt once
  the surface includes a path outside `docs/`, `ai-runbooks/` and `mkdocs.yml`,
  per the
  [handoff](../../references/kangal-build-module-research.md#review-and-fix-handoff),
  and recheck touched `follow-up`, `rejected` and `accepted` entries under
  the closure rules.

## Step 3: Fix and test

- Record the test failing before the fix and passing after
  ([TEST-3](../../references/kangal-module-conventions.md#test-3-what-tests-must-prove)).
- For a docs or runbook finding, the triage probe is the before-and-after
  check: for example, the MkDocs build or link check, or a grep that shows
  the defect.

## Step 4: Local check

The local check proves only that the fix brought no new mistake. It is not a
review and does not hunt for unrelated issues.

1. Run `gofmt -l`, `go vet`, the repository linter, and `go test -race` on
   the affected packages.
2. Run `kangal_fix_checks "$fix_base"`. Exit code 2 is a failed local check,
   not a pass. Resolve every hit on the fix's
   lines, or justify it in the ledger as not a violation of the mapped rule
   (for example CHK-2 for a root-owned system path, CHK-5 for a constant that
   is not a limit).
3. Compare `kangal_fix_diff "$fix_base" --name-only` and the diff itself
   with the declared surface and its recorded scope changes. For each file,
   field, limit or state outside them: when the fix needs it, record a scope
   change (see "The fix ledger"); otherwise revert it, and record any
   remaining need as a new ledger entry, triaged in Step 1 like any finding.
4. Run the checks the declared surface and its scope changes trigger:

   | Declared surface | Check |
   |---|---|
   | Provider data held past a callback | The data is copied while the item is valid (pitfall A5) |
   | New or changed limit, or a larger field | The limit is a permitted kind in BOUNDS, never a limit on evidence; a timeout comes from its BOUNDS row or a declared exception; every consumer of the value is audited; the record is emitted whole, with no record-size check or module chunking (the output writer splits it) |
   | New parsing of untrusted input | Worst-offender threats; linear time; raw evidence kept |
   | State across callbacks or a flush | Callback-error and production-sink cancellation tests |
   | New field, record kind or counter (with its user decision when the Invariants reserve it) | FIELD vocabulary; docs field reference; status counters; `event_time_desc` |

5. When the failing-first test cannot show the root cause, or one test covers
   several branches, run a targeted mutation to confirm a test detects the
   failure, then restore the code. Record `mutation: <result>` or
   `mutation: skipped (<why>)` in `resolution`.

A failure goes back to Step 3. Do not hand a failing local check to review.

## Step 5: Fix review

Write the fix's diff with `kangal_fix_diff "$fix_base" >
.kangal/fix-diff.patch`, and copy it to the round's numbered patch
(`.kangal/fix-diff-<n>.patch`, overwritten when Steps 4 and 5 rerun within the
round). Run [`/kangal-review`](../../commands/kangal-review.md)
in fix-review mode, and pass it `fix_base`, the patch file, the
`kangal_fix_diff "$fix_base" --name-only` file list, the ledger with its
declared surfaces, and `.kangal/module-spec.approved.md` and
`.kangal/live-test-notes.md` when they exist. Reviewers do not compute diffs, so they work from these.
The Go lane runs `go-code-reviewer`, plus `go-concurrency-reviewer` and
`go-testing-reviewer` when the fix triggers them
([review team](../../agents/go-code-reviewer.md#review-team)).

Set each entry of this round `fixed` when the review raises no objection
against it (see the closure rules); a new or reopened entry whose
`introduced_by` names it is not an objection against it. If every entry then
meets the closure rules and the review reports no new or reopened finding, go
to Step 6; a review label closes nothing.

Otherwise record the objections in the ledger:

- an objection that is the same finding as an entry is noted on that entry (a
  return only if the entry was `fixed`; Step 1 counts it);
- an objection to an out-of-surface edit or to a change reserved for the user
  is noted on the entry it serves, is not a return, and is resolved in this
  round: record the scope change or revert the edit (Step 4.3; a change
  reserved for the user follows the stop, revert and escalate rule in "The fix
  ledger"). Then rerun Steps 4 and 5 only for the entries whose only
  objections are of this kind and that still have edits left (with none, go
  back to Step 1);
- any other is a new entry, or reopens a matching entry, with `introduced_by`
  per "Same finding".

Then go back to Step 1.

At the end of the second and every later fix-review round (counted across
the whole ledger, never reset by a full review; rerunning Steps 4 and 5 within
a round does not start a new one), if any in-delta (including made
reachable) Critical or Major entry, or any Critical entry, is
still unresolved (closure rules), other than one waiting on a user scope
decision or an `unverified` entry (Step 1 escalates it with its own options),
stop and
escalate those entries with the same three options: redesign, fix
differently, or accept as a recorded risk.

When this skill runs for an early slice review in `/kangal-build-module`,
objections loop as usual; stop where Step 5 would go to Step 6. The full
review runs at the end of the build.

## Step 6: Full review and handoff

Reconcile the [review and fix handoff](../../references/kangal-build-module-research.md#review-and-fix-handoff)
against Git (additions, deletions, reversions). Rerun each `stale` check and
live receipt against the current tree and mark it `current` under
the handoff's evidence-validity rules (the rerun may fail), or mark it
`unavailable` with the reason and residual risk. A live rerun rewrites the
lines `kangal-live-test-module` owns; refresh another writer's line when its
content changed.
Then run the full `/kangal-review` with that complete handoff as the final gate.

A full-review finding that is the same finding as a `fixed` entry is a return
of that entry; one that matches no entry is a new entry. When the finding sits
on, or is made reachable by, a line a kept round patch adds or changes (match
the hunk by content, not line number), set `introduced_by` to the entry whose
declared surface or scope change for that round covers it: on the new entry,
or on the matching entry the fix made reachable, which reopens ("Same
finding"). For any other matching entry, recheck the closure rules against
current evidence before answering with its ledger record. Returns, unresolved findings and new
Critical or Major findings start another pass through Step 1; new Minor
findings become `follow-up` entries without another pass. Stale affected evidence cannot support a final
pass (see the handoff's evidence-validity rules).

When the full review passes, present:

- the reconciled handoff and evidence validity, including unavailable checks;
- each ledger entry with its root-cause chain and decision;
- the scope changes and the decisions, with their approvals;
- the tests that failed before and pass after each fix;
- the commands run in the local check, with results;
- the follow-ups for the user to file as tickets;
- risks the user accepted, with their decision references;
- confirmation that the diff is unstaged and uncommitted.
