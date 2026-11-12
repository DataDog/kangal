<!-- AI agents: read and use the [writing standards](../ai-runbooks/references/kangal-writing-standards.md) before you write this text. -->

<!--
PR title: use conventional commits, for example `feat: add Safari history module`
or `fix: correct timeout handling`.

Write from the actual diff and commit history. Do not claim behavior that the code does not implement.
-->

## TL;DR

<!-- What changed and why. One to three short paragraphs. -->

## Outcomes

<!-- Concrete improvements that this diff delivers. Short bullets. Results only, not implementation details. -->

-

## Benefits

<!-- Why the outcomes help users, operators, or maintainers. Short bullets. Do not repeat Outcomes or promise future effects. -->

-

## Goal and non-goals

### Goals

-

### Non-goals

<!-- Make the scope boundary explicit. Do not list speculative work. -->

-

## Before and after

<!-- Include only differences that help a reviewer understand the change. -->

| Area | Before | After |
| --- | --- | --- |
| | | |

## Architecture

<!--
Small Mermaid flowchart that compares components and ownership before and after.
Use exact package, module, and command names from the diff.
If ownership does not change, show the changed interaction only.
-->

```mermaid
flowchart LR
  A[Before] --> B[After]
```

## Data flow

<!--
Where data comes from, where it is retained or transformed, and where it goes.
Use a small Mermaid flowchart when the flow changes. If it does not change, write "No change."
-->

## Execution flow

<!--
Mermaid sequence diagram for changes to runtime order, process boundaries, or user interaction.
If execution does not change, write "No change."
-->

## Validation

<!-- Tell reviewers how you verified the change. Delete lines that do not apply. -->

- [ ] `make test` (or `go test ./...`) passes
- [ ] `make lint` (or `golangci-lint run`) passes
- [ ] Live-tested on macOS: <!-- macOS version and architecture -->
- [ ] For a module: `/kangal-review` passed. Readiness: <!-- review-ready or merge-candidate -->
- [ ] Documentation updated under `docs/`

<!-- Optional: add risks, trade-offs, rollout details, or follow-up work only when they help the review. -->
