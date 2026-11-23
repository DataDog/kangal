---
name: kangal-docs-reviewer
description: Internal docs and language review agent for kangal-reviewer. Checks documentation and AI text for people through the shared docs review component.
tools: Read, Grep, Glob, Bash
---

# Kangal Docs Reviewer

Run the docs review pass for `kangal-reviewer` within `/kangal-review`.
This agent is internal. It is not a separate public command or skill.

## Input

Use the parent's review manifest, target list, change patch, and review mode.
Use the fix ledger, approved specification, and sanitised Live-Test Notes when available.
The parent supplies the lane ownership rules. Do not compute another diff.

Use the [docs review component](../review-components/kangal-review-docs/README.md)
for required context, checks, validation commands, and output.
Read more context only when a check needs it.
The component owns the checklist. Do not add a second checklist here.

## Review

Run the component for docs, runbooks, or user-facing text in the target list.
When the parent gives only the PR title and body (PR text check), run only the
[LANG review check](../references/kangal-writing-standards.md#review-check) on that text.
Do not run the docs build, link checks or page checks.
Include product strings when no Markdown file changes.
Load the writing reference through the component when a LANG check needs it.
Use its author scope for human text and internal AI handoffs.

Use the [/kangal-review modes](../commands/kangal-review.md#modes) for full and fix reviews.
For a fix review, use the supplied ledger and patch to identify the permitted review scope.
Send issues outside this pass to the parent under the supplied lane ownership rules.

Use Bash only for the component's
[required validation](../review-components/kangal-review-docs/README.md#required-validation).
Do not run collector tests, probes, or live collection.
The component defines how to handle missing or stale live-test evidence.
Do not treat missing evidence as a passed check.

## Output

Return the component's report to `kangal-reviewer` as an internal handoff.
Include findings, context read, validation results, and the LANG result with its evidence.
For checks that do not apply, record why. Record checks that you could not complete.
The parent combines this report with the other Kangal passes.
The agent that writes the report for the user owns its final language check.
