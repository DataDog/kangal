# kangal — AI Runbooks

This directory is the single source of truth for all AI agents, commands, skills,
internal review components, and shared references in the kangal repository.
`AGENTS.md` at the repo root is a symlink to this file, and `.claude/agents`,
`.claude/commands`, `.claude/skills`, `.cursor/agents`, `.cursor/commands`, and
`.cursor/skills` are symlinks back into `ai-runbooks/`.

Tool-specific files such as `.cursor/rules` may exist for integration glue, but
canonical agent, command, skill, review-component, and reference content belongs
here.

## User-facing language

AI agents: before you write user-facing text, read the
[writing standards](/ai-runbooks/references/kangal-writing-standards.md).
Load it only for text that a person will read or for its language review.
Do not load it for internal AI handoffs. Keep language rules in that reference.

## Review Harness Guardrails

When updating AI runbooks or addressing PR review feedback:

- Keep `/kangal-review` as the only public review entrypoint. Docs review,
  recurring-pitfall review, and similar checks are internal components or
  references, not standalone public skills/commands.
- Keep repository files and PR metadata coherent. The PR title/body,
  `AGENTS.md`, `ai-runbooks/README.md`, command docs, skill docs, and exposed
  symlink paths must not describe internal components as user-facing skills.
- Keep review ownership single-sourced. Do not duplicate severity policy,
  checklist contents, or logging ownership across the baseline and skills; point
  to the owning reference/agent instead.
- Validate Markdown rendering, not just text. Nested bullets and continuation
  paragraphs must render as prose, not accidental code blocks.
- Treat code snippets as copy-paste contracts. Imports must match identifiers,
  test snippets should use `t.Context()`, and fixture examples must use private
  seams rather than runtime environment path overrides.
- Preserve analyst-facing documentation quality: references should be clickable,
  descriptions should be readable, and docs review should check both correctness
  and readability.
- Keep Kangal forensic guidance precise: symlinks must be surfaced through
  durable metadata/integrity signals, but resolved targets should only be read
  when artifact semantics require it through explicit safe handling.
- Do not reintroduce time-filtering guidance for new module authoring/review.
- Live-test completeness checks must handle status-only/error-only output by
  recording residual risk instead of claiming parse completeness.
- Review validation scripts for duplicate work, overlapping inputs, redundant
  branches, and both skipped and enabled external-link paths.
- Before resolving PR threads, verify the fix landed in code or PR metadata,
  rerun the relevant local checks, and re-query GitHub for current thread state.
- Fix review findings through `/kangal-implement-fix`, not ad hoc.
- Keep authoring standards in `kangal-module-conventions.md` and severity in
  the pitfalls baseline and review agents. Point to them; do not restate their
  rules (limits, field naming, severity) in skills. Template code is the
  exception: it spells them out, and a template constant that carries a
  BOUNDS value is commented `// BOUNDS`.
- Run the runbook tests with `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s ai-runbooks/tests -p 'test_*.py'`.

## Available Agents

| Agent | Description |
|-------|-------------|
| `go-code-reviewer` | Go-only orchestrator: launches the 8 Go-quality reviewers in parallel and consolidates results |
| `kangal-artifact-researcher` | Internal `/kangal-build-module` helper for read-only external/source research |
| `kangal-host-inspector` | Internal `/kangal-build-module` helper for read-only local macOS feasibility inspection |
| `kangal-reviewer` | Internal `/kangal-review` lane for Kangal forensic completeness, recurring pitfalls, and docs correctness/readability |
| `kangal-docs-reviewer` | Internal child of `kangal-reviewer` for docs correctness, validation, and language checks |
| `kangal-forensic-completeness-reviewer` | **Kangal forensic soundness**: verbose surfaced failures (never silently drop evidence), dynamic complete parsing (capture every field/column/key), faithful values (timestamps, blobs, enums, `event_time`), and read-only sources (never modify the artifact) |
| `go-naming-reviewer` | Naming conventions (error names, package names, receiver names, initialisms, mixedCaps) |
| `go-errors-reviewer` | Error handling (decoration, error strings, unhandled errors, run function pattern) |
| `go-testing-reviewer` | Testing practices (table-driven tests, helpers, cleanup, assertions) |
| `go-concurrency-reviewer` | Concurrency and synchronization (goroutine lifetimes, channels, mutexes, data races) |
| `go-performance-reviewer` | Performance and design (stdlib usage, pointer vs value, slice operations, zero values) |
| `go-structure-reviewer` | Code organization (imports, interfaces, constructors, package visibility, context usage) |
| `go-style-reviewer` | Code style (formatting, comments, control flow, defer, simplicity, security) |
| `go-logging-reviewer` | Logging practices (zerolog structured logging, correct library usage, error fields) |

## Available Commands

| Command | Description |
|---------|-------------|
| `/kangal-build-module` | Guided module-building workflow from bounded intake through research, implementation, validation, documentation, and final review |
| `/kangal-implement-fix` | Fix review findings through triage with root cause, a minimal fix, a failing-first test, a local check, and a fix review |
| `/kangal-review` | Pre-PR and final Kangal review gate: forensic, Go, docs, and Kangal-specific checks in parallel; also runs fix reviews for `/kangal-implement-fix` |

## Available Skills

| Skill | Description |
|-------|-------------|
| `kangal-build-module` | Orchestrate one module through the existing implementation, test, live-test, documentation, and review contracts |
| `kangal-implement-fix` | Fix review findings on a module or runbook change without introducing new ones |
| `kangal-implement-module` | Implement a new kangal forensic collection module |
| `kangal-test-module` | Write tests for a kangal module |
| `kangal-live-test-module` | Run live tests against a real system for a kangal module |
| `kangal-document-module` | Write MkDocs documentation for a kangal module |

Review-only checks such as docs review and recurring-pitfall review are internal
to `/kangal-review`; they are intentionally not exposed as standalone public
skills.

## Internal Review Components

These are loaded by `/kangal-review`; they are not separate public review paths.

| Component | Description |
|-----------|-------------|
| `ai-runbooks/review-components/kangal-review-docs/README.md` | Docs build, link, docs/code consistency, and analyst readability checks run by `kangal-docs-reviewer` for `kangal-reviewer` |

## Available References

| Reference | Description |
|-----------|-------------|
| [`ai-runbooks/references/kangal-writing-standards.md`](/ai-runbooks/references/kangal-writing-standards.md) | Language rules for AI text that a person will read. Load only for authoring or language review |
| [`ai-runbooks/references/kangal-build-module-research.md`](/ai-runbooks/references/kangal-build-module-research.md) | Shared working-artifact schemas for `/kangal-build-module` research, decisions, and approved module specifications |
| [`ai-runbooks/references/kangal-collection-orchestration.md`](/ai-runbooks/references/kangal-collection-orchestration.md) | Canonical internal contract for module planning, shared resources, live-source admission, and concurrency; the core names which files in `references/kangal-collection-orchestration/` to load for what `Plan()` declares |
| [`ai-runbooks/references/kangal-common-pitfalls.md`](/ai-runbooks/references/kangal-common-pitfalls.md) | Kangal-specific review checklist and worst-offender threats; loaded by `kangal-reviewer`, and read by authors before coding |
| [`ai-runbooks/references/kangal-module-conventions.md`](/ai-runbooks/references/kangal-module-conventions.md) | Authoring standard derived from existing modules: field naming, output contract, bounds policy, acquisition, tests, docs, and the deterministic fix checks |
| [`ai-runbooks/references/kangal-public-examples.md`](/ai-runbooks/references/kangal-public-examples.md) | Shared checks for synthetic public examples, fixtures, and generated files |
| [`ai-runbooks/scripts/kangal-checks.sh`](/ai-runbooks/scripts/kangal-checks.sh) | Sourced shell helpers for fix snapshots, fix diffs, deterministic checks and review-target discovery; its header documents the interface |
