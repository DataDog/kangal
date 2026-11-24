---
description: Kangal pre-PR and final review gate - Go quality plus Kangal-specific correctness in one flow
---

Review the specified files or directory for Kangal. `/kangal-review` is the
single public pre-PR and final review entrypoint for module and runbook PRs. It
builds one review manifest, then runs two lanes:

1. `go-code-reviewer` for Go quality only, with focused concurrency and
   testing reviewers for relevant changes
2. `kangal-reviewer` for forensic completeness, recurring Kangal pitfalls, and
   docs correctness/readability

`kangal-reviewer` delegates docs checks to its internal `kangal-docs-reviewer` child,
which runs only when the [docs pass rule](#docs-pass) selects it.
That child loads the docs review component and the [writing standards](../references/kangal-writing-standards.md) for LANG checks.
Load the same reference before you write the report for the user.
Do not give it to other review agents only for internal handoffs.

## Modes

- **Full review** (default) reviews the whole change since `review_base`, the
  merge base of `HEAD` and `origin/main` (`main` when target discovery falls
  back to it). It is the pre-PR gate and the final gate.
- **Fix review** runs when `/kangal-implement-fix` passes its fix ledger,
  `fix_base` (from `.kangal/fix-base`), the patch file from `kangal_fix_diff`
  and its `--name-only` file list, plus the approved specification and
  Live-Test Notes when they exist. A user-requested fix review needs the first
  four inputs; without them, run a full review. Its targets are the files in that list.
  Pass the patch file and the ledger to both lanes as context. Both lanes:
  - confirm each ledger entry this round fixes is resolved at its stated root
    cause, not only where it was reported;
  - check the fix is efficient: minimal, inside the surface the ledger
    declares plus its scope changes, and reusing existing code. Report an
    out-of-surface edit with no scope-change row, or any change the invariants
    reserve for the user that neither the specification nor a user decision
    ID approves, against the ledger ID of the entry it serves; `kangal-reviewer`
    rates it under the severity contract;
  - inspect context as needed, but report new issues only on fix lines (the
    ledger's "Fix line" term) or on unchanged lines those fix lines make
    reachable. An objection that an
    entry's root cause is not fixed may cite any line, such as another
    instance of the class.

  A fix review does not re-review unchanged code that no fix line makes
  reachable. Report each objection against
  a ledger ID or as a new finding on a fix line or a line it makes reachable.
  A different defect on a fix line is a new finding naming the fix's ledger ID
  as `introduced_by`, not a return. A defect on a line a fix line makes
  reachable that matches a ledger entry is reported against that entry,
  naming the fix; otherwise it is a new finding with `introduced_by` (see
  "Same finding" in the
  [fix ledger terms](../skills/kangal-implement-fix/SKILL.md#terms)). Launch
  each Kangal-lane pass whose owned rules or context sections the declared
  surface, its scope changes or the checks they trigger touch
  (`/kangal-implement-fix` Step 4). Apply the
  [Go review team](../agents/go-code-reviewer.md#review-team) triggers and
  the [docs pass rule](#docs-pass) to the fix's surface and its scope changes.

Do not edit files while a review runs. Record the reviewed commit, or a
working-tree hash from `kangal_snapshot`, in the manifest; if the tree changes
during the review, discard the results and run it again.

Load [`kangal-checks.sh`](../scripts/kangal-checks.sh) (one inventory for
snapshots, fix diffs and discovery). Without a target, run `kangal_review_targets`; a nonzero
exit stops the review. Explicit targets must be in the inventory (fix mode:
`kangal_fix_diff "$fix_base" --name-only -- path`); expand directories against
the inventory and reject unsupported files instead of skipping them.

`kangal_review_targets` prints unique `status<TAB>path` lines. Track `D`
entries separately (renames are deletion plus addition) and reconcile a path
with several statuses against its current state without discarding deletion
context. Keep deletions as targets and ask the user only which context to
emphasize (deletion, replacement files, or a path). If the set is empty, ask for a path,
module name or file list.

Accept the sanitized `.kangal/module-spec.approved.md` and
`.kangal/live-test-notes.md` files as context when they exist
(`/kangal-build-module` and `/kangal-implement-fix` pass them). With live-test notes, also run
`kangal_fix_diff "<Implementation identity>" --name-only` once and put its
paths in the manifest (exit 2: record "unavailable"); reviewers do not compute
diffs. Do not add ignored context artifacts to the review target set or
tracked diff, and do not pass raw live output to reviewers. A standalone
`/kangal-review` does not require these workflow-specific artifacts.

Build a small review manifest once before launching reviewers:

```markdown
## Review Manifest

### Targets
- Added/copied/modified/renamed files: [...]
- Deleted files: [...]
- Runbook support files: [...]

### Modules
- Module names: [...]
- Module source files: [...]
- Same-package helpers/tests: [...]
- Direct call sites and shared helpers: [...]
- Registry entries: [...]
- `cmd/kangal/modules.go` imports: [...]

### Docs
- Related module docs: [...]
- `mkdocs.yml` nav entries: [...]
- Runbook docs: [...]
- Runbook support scripts: [...]

### User-facing text
- Changed documentation, code strings, templates, and diagram labels: [...]
- Available PR title/body or draft text: [...]
- AI-written parts, human-written parts, and unknown authorship: [...]
- Language source issue and access: [...]
- Pending text not yet available: [...]

### Contract and validation context
- Approved module specification: [...]
- Sanitized live-test notes: [...]
- Paths changed since the notes' Implementation identity: [...]

### Review state
- Mode: full | fix review
- Reviewed commit or working-tree hash: [...]
- Fix ledger (context in both modes, when one exists): [...]
- Change patch and its base (`review_base` in a full review, `fix_base` in a fix review): [...]
- Declared surfaces (fix review only): [...]
- Docs pass: run, PR text check only, or skipped, with the reason: [...]
```

Identify context from package paths, module `Name()` values, docs `Source code`
headers, registry references, and `mkdocs.yml` nav entries. Do not duplicate
this context-building work inside each lane. When the workflow context is
present, use it to check the targets against the approved collection contract,
recorded decisions, live-test result, independent comparison, and
parsing-completeness result. Pass the manifest to both lanes.

When the target changes `internal/collection/**`, an orchestration/scheduler
package, or CLI collection concurrency, add these consistency files to the
manifest as context when they are not already targets:

- `docs/ARCHITECTURE.md`
- `docs/assets/collection-planning.svg`
- `docs/assets/collection-runtime.svg`
- `docs/assets/collection-resources.svg`
- `docs/assets/collection-filesystem-data.svg`
- `docs/assets/collection-filesystem-execution.svg`
- `docs/assets/collection-unified-log.svg`
- `docs/assets/collection-file-identity.svg`
- `docs/assets/collection-lazy-data.svg`
- `docs/assets/collection-lazy-concurrency.svg`
- `docs/assets/collection-output.svg`
- `docs/assets/filesystem-timeline-scope.svg`
- `docs/assets/filesystem-timeline-stream.svg`
- `docs/guide/quick-start.md`
- `docs/guide/modules-and-groups.md`
- `docs/guide/output.md`
- `docs/output/coverage.md`
- `docs/output/status-record.md`
- `docs/output/collection-manifest.md`
- `docs/output/record-schema.md`
- `ai-runbooks/references/kangal-collection-orchestration.md` and every file in
  `ai-runbooks/references/kangal-collection-orchestration/`
- `ai-runbooks/skills/kangal-implement-module/SKILL.md`
- `ai-runbooks/skills/kangal-test-module/SKILL.md`
- `ai-runbooks/skills/kangal-implement-module/templates/filesystem-consumer.md`
- `ai-runbooks/skills/kangal-implement-module/templates/unified-log-consumer.md`
- `ai-runbooks/skills/kangal-test-module/templates/filesystem-consumer.md`
- `ai-runbooks/skills/kangal-test-module/templates/unified-log-consumer.md`
- `ai-runbooks/references/kangal-common-pitfalls.md`

When the target includes the `filesystem_timeline` module or its docs page,
add that page and the two `filesystem-timeline-*.svg` diagrams as context too:
the docs lane's timeline checks apply to that page whether or not
orchestration changed.

These remain context rather than automatic edit targets. Keep `/kangal-review`
as the two-lane public entrypoint; do not create a separate orchestration review
command or skill.

### Docs pass

Apply this rule in full and fix reviews. Run the full docs pass
(`kangal-docs-reviewer`, launched by `kangal-reviewer`) when the change
touches at least one of these:

- any Markdown file in the review inventory (including `README.md` and
  `CONTRIBUTING.md`), any file under `docs/`, `ai-runbooks/` or `overrides/`,
  `mkdocs.yml`, or `check_links.py`;
- documented behaviour, also without a doc change: code whose behaviour a
  docs page or the README describes. Examples:
  - `internal/modules/**` (module pages): timestamp meaning, field type or
    value, source paths, limits, partial rules;
  - a record field, record kind or status counter that Kangal emits;
  - `internal/output`, `internal/upload`, and `internal/cli` flags,
    defaults, output and help text (archive, `--no-archive`,
    `--split-size`, upload, compression, `--progress`);
  - collection and orchestration code (`internal/collection/**`, the
    scheduler, CLI collection concurrency, `filesystem_timeline`): the docs
    lane checks `docs/ARCHITECTURE.md` and the diagrams in the
    consistency-file list.

Otherwise skip the full docs pass. When a PR title or body exists, run only
the PR text check: `kangal-reviewer` gives `kangal-docs-reviewer` only the PR
title and body for a LANG check, with no docs build and no page checks.

Record the decision and the reason in the manifest ("Docs pass"). For text
that no check read, the report gives the LANG result as
`not checked (docs pass skipped: <reason>)`, never `not applicable`. A PR body
that AI will write is still a pending check (resolution policy).

Before launching, write the change patch, so both lanes can tell in-delta
lines from pre-existing ones (severity contract). In a full review, set
`review_base=$(git merge-base HEAD origin/main)` (with `main` when target
discovery falls back to it) and run
`kangal_fix_diff "$review_base" > .kangal/review-diff.patch` (create the
git-ignored `.kangal/` first if needed); a nonzero exit stops the review. In a
fix review, use the patch `/kangal-implement-fix` passes. Record the base and
the patch path in the manifest.

Launch two Task tool calls in parallel:

1. `go-code-reviewer`
2. `kangal-reviewer`

Prompt both agents with the same manifest, the resolved target list, the
change patch, and the lane ownership and report rules below; each lane passes
the patch to its sub-reviewers. Tell them the contract and validation
artifacts are context rather than review targets, and to inspect extra context
only when needed to validate a finding.

### Lane ownership

A finding belongs to the lane that owns the contract it violates, whichever
lane found it:

| Owner | Contracts |
|---|---|
| `kangal-reviewer` | Worst-offender threats W1–W5; every entry in `kangal-common-pitfalls.md`; the OUT, FIELD, BOUNDS and ACQ-1–ACQ-8 rules in `kangal-module-conventions.md` (record shape and size, the status record and its cancellation contract, field names, limits, acquisition safety); module conformance (plan, registry); the fix ledger's declared surface and scope changes; a change the fix skill's Invariants reserve for the user that neither the specification nor a user decision ID approves; docs |
| `go-code-reviewer` | Go correctness outside those contracts (panics, races, leaks, resource handling, error wrapping, standard-library misuse); in the conventions, ACQ-9 and NAME, and TEST (`go-testing-reviewer`); structure, style and performance |

`kangal-module-conventions.md` owns the OUT, FIELD, BOUNDS, ACQ, NAME, and TEST rules.
The [writing standards](../references/kangal-writing-standards.md) own LANG.
The Kangal lane also owns LANG findings.
`kangal-common-pitfalls.md` owns W1–W5 and its checklist.
Use the owning text in full and fix reviews. Do not copy its rules.

Test-related pitfalls (C1, C4 and the section D test-fixture entries D1–D4)
belong to `kangal-reviewer`; TEST findings that are not one of them belong to
the Go lane.
When a finding violates contracts in both rows, `kangal-reviewer` owns it (an
I/O error recorded as a tampering refusal misclassifies evidence, W4).

A lane that finds an issue owned by the other lane reports it under
"Cross-lane items" with its scenario and contract, but no severity.

### Report rules

- Critical and Major findings are reported in full (the severity contract
  below).
- Minor findings are one line each: `file:line`, the finding, and the fix in a
  clause. One line holds one finding. Group them by theme and report at most
  15, keeping those closest to Major. Give the rest only as
  `Theme: N (file, file)` lines, with no item text, except when a fix ledger
  is passed: then list every Minor, one line each.
- A "no findings" report, from a lane or from one of its reviewers, is
  complete only when it names the target files, context files, commands,
  checklist sections and high-risk checks it actually performed. Otherwise record the residual
  review risk or run a more specific pass.

Severity follows the severity contract in
[`kangal-common-pitfalls.md`](../references/kangal-common-pitfalls.md#how-to-use-this-checklist)
(Go lane: the `go-code-reviewer` rubric). Reviewers do not probe findings with
tests or commands; `/kangal-implement-fix` triages each one: it proves a
finding that would block, rejects one only with evidence, or keeps it
`unverified`.
When a fix ledger is passed, reviewers check new findings against it: a
finding that is the same finding (as the fix ledger defines it) as a
`rejected`, `follow-up` or `accepted` entry cites the entry rather than being
reported as new, and names the fix line that makes it reachable, if any (the
entry then reopens).

After launching both tasks, tell the user they can see the Go and Kangal review
lanes running separately in the UI. When consolidating:

- De-duplicate by file:line and root cause.
- The owning lane's severity is final. When both lanes report the same root
  cause with different severities, use the owner's.
- A cross-lane item that the owning lane did not report is rated at
  consolidation by the owning lane's source (the pitfalls severity contract or
  the `go-code-reviewer` rubric). Label it "rated at consolidation".
- Apply the report rules to the consolidated Minors.
- Surface `kangal-reviewer` Critical/Major findings before general Go
  findings.

### Resolution policy

- Use the [author scope](../references/kangal-writing-standards.md#author-scope) to select text for LANG checks.
  An incomplete required LANG check blocks approval only for text where a
  confirmed violation is Major (the severity contract's LANG bullet); for
  other text, report it with the Minor findings. Record the unresolved
  rule or word use and the missing evidence. Get the required evidence or the user's
  explicit acceptance of that specific risk. Do not claim complete compliance.
  A missing future PR body that AI will write is a pending check. Do its language review before submission
  and again after creation. Do not claim that absent text passed.

- In-delta Critical and Major findings, and any Critical finding, block the
  review, unless the user accepted the finding as a recorded risk (a decision
  ID in the decision log or fix ledger), or the fix ledger holds it `rejected`
  and it still meets the closure rules. Fix them through
  `/kangal-implement-fix`, which runs fix reviews until they are resolved or
  escalated; its last step runs the full review.
- Pre-existing Major findings outside the change are reported as follow-ups,
  unless the change makes them reachable; a reachable one counts as in-delta,
  including for `/kangal-implement-fix`'s round limit.
- Minor findings never block and never start a fix round; they are reported
  as follow-ups.
- A finding that returns a second or later time after a fix goes to the user, who
  decides whether to redesign, fix differently, or accept it as a recorded
  risk. Only the user can accept a Major or Critical finding.

Include the LANG result and evidence in the consolidated report.
