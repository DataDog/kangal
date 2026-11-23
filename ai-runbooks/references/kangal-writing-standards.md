# Kangal AI writing standards

## Authority and loading

These instructions are for AI agents. Use ASD-STE100 Simplified Technical English for user-facing text that you write or change.
Read this reference when you will write text for a person or review that text for LANG.
This includes text in module design and implementation that a person will read.
Read it again if its rules change during the task.
Do not load or pass this reference for internal AI communication.

This file owns Kangal's AI language guidance. Other files link here. Do not copy its rules. The [module conventions](kangal-module-conventions.md#lang-user-facing-language)
delegate the LANG contract to this file.

The official source is [ASD-STE100 Issue 9, dated 15 January 2025](https://www.asd-ste100.org/assets/files/ASD-STE100_ISSUE9.pdf).
Use Part 1 for writing rules and Part 2 for dictionary entries.
This guide does not replace the standard. It does not include the dictionary.
Keep an official copy that you can read during writing and review.
Record the issue used. Record each change to the required issue.

## Text covered

The requirement is applicable to AI-written text in these sources:

| Surface | Examples |
|---|---|
| Documentation | Module pages, contributor guides, runbooks, diagram labels, captions, and public code comments |
| Product text | CLI help, module descriptions, status explanations, errors, and log messages written by Kangal |
| Work reports | Agent replies, research reports, review findings, PR descriptions, and issue descriptions prepared for a person |
| Templates | Instructions and example prose that authors will copy |

Do a language check of new or changed text. Read the adjacent text to understand its meaning.
Do not rewrite an unchanged document only because this rule was added.
An existing document is not an alternative language standard.

### Author scope

Human authors can use their own writing style. We recommend ASD-STE100 for human-written text, but it is not required.
Do not block approval of human-written text because of this language standard.

For text with both human and AI changes, check only the parts that AI writes or changes.
Use task records or author statements to identify those parts. Do not infer AI authorship from writing style.
If authorship is unknown, record that fact. Do not block approval or require proof of human authorship.
The AI reviewer must use this standard for a report that a person will read.

Internal AI messages, research notes, and review handoffs are outside the language requirement.
Keep their required data and schemas. The agent that prepares text for a person must use this standard for that text.

Technical correctness, evidence, required content, and page structure keep their existing review requirements for all authors.

## STE rule map

Use this map to find the applicable rules in the official standard.

| Subject | Required check | Issue 9 rules |
|---|---|---|
| Vocabulary | Use the dictionary for approved words, meanings, parts of speech, and forms. Do a separate check of technical terms. | 1.1–1.14 |
| Noun groups | Limit a multi-word noun to three words, subject to the standard's technical-noun exception. | 2.1–2.2 |
| Verbs | Use permitted forms and tenses. Use verbs for actions. Use the active-voice rule and its descriptive exception. | 3.1–3.7 |
| Sentences | Keep necessary words. Do not use contractions. Use lists and connectors where required. | 4.1–4.5 |
| Procedures | Limit sentences to 20 words. Give one instruction per sentence, except actions that occur at the same time. Use commands. Put necessary conditions first. | 5.1–5.5 |
| Descriptions | Limit sentences to 25 words. Keep one topic per paragraph and at most six sentences per paragraph. | 6.1–6.6 |
| Safety text | Give the risk and necessary step. | 7.1–7.3 |
| Counting | Use the standard's punctuation and counting rules for lists, parentheses, quoted text, and technical nouns. | 8.1–8.7 |
| Revision | Make sure that changes keep the meaning. Use the same term for the same item. | 9.1–9.4 |

Do not use whitespace counts as proof of compliance. Refer to section 8 for
each count. For example, a technical noun can contain spaces.

## British English

Kangal prefers British English. AI agents must use British English spelling for text within the [author scope](#author-scope).
For example, use `cancelled`, `colour`, and `behaviour` in prose.
This is Kangal's style directive under ASD-STE100 Issue 9, rule 1.14, which permits a different spelling directive.
All other STE rules and approved word meanings are still required.
Keep the spelling of [protected text](#kangal-terms-and-protected-text), including Go identifiers such as `context.Canceled`.

## Kangal terms and protected text

Use the dictionary for general words. Use section 1 for technical
nouns and verbs. Record each technical term's meaning, part of speech, and category in the working notes. A missing dictionary entry alone
does not make a word a technical term.

Use the same Kangal name for the same item. For example, `ModulePlan` names a Go
type, `collection_status` names a record kind, and SQLite names a database
system. Their contracts are in the
[module conventions](kangal-module-conventions.md) and
[collection contract](kangal-collection-orchestration.md).
Do not change names to make these contracts easier to read.

Keep source evidence, verbatim quotations, identifiers, schema keys,
enum values, paths, URLs, flags, commands, and format placeholders.
Do not change a captured error or an artifact value because of a language rule.
Do a language check of the explanation and the Kangal-authored part of a message.
Do a language check of human-readable strings in code blocks.

Keep [Go error formatting](../agents/go-code-reviewer.md#error-string-formatting),
[Go doc-comment structure](../agents/go-code-reviewer.md#comments), and
[logging contracts](kangal-module-conventions.md#acq-9-logging) with their owners.
These contracts control their technical form. Use STE for the language within
that form. Keep fixed output tokens such as `cancelled`.
Do not add prose to a command, identifier, or label to make it a sentence.

Identify quoted examples of incorrect writing as such. Supply a corrected version.
Do not copy an incorrect example into new text.

## Reader and meaning

Give information about the reader's task and the related evidence before parser details.
For an analyst, connect implementation details to their effect on interpretation.
Keep the required content and page structure in the
[documentation template](../skills/kangal-document-module/SKILL.md#document-template).

Remove filler and claims that occur again. Give the operation, result, and next step
when applicable. Keep the initial degree of certainty when you rewrite text.
Keep the difference between a possible explanation and a fact.
Keep source references near the related claims. Obey the
[docs citation contract](../review-components/kangal-review-docs/README.md#docscode-consistency).

These Kangal examples show changes in text:

| Incorrect example | Replacement | Check |
|---|---|---|
| “Utilize the CLI to initiate collection.” | “Use the CLI to start collection.” | Dictionary word selection |
| “The file was read by the module.” | “The module read the file.” | Active voice |
| “Collection failed.” when one source failed | “Kangal could not read this file. Kangal collected other files.” | Keep the actual result |
| “The module is capable of reading the file.” | “The module can read the file.” | Remove words that are not necessary |

The last two examples show local clarity requirements. They do not give
an exception to dictionary or grammar checks.

## Author check

1. Identify the text surfaces that you, as an AI agent, will add or change.
2. Read this reference before you write module messages, documentation, or reports.
3. Use the official rules and dictionary when you write. Do a check of each word that you are not sure about.
4. Read the result for meaning and compare protected text with its source.
5. Record the surfaces checked, the standard issue, and any unresolved usage.
6. Run [/kangal-review](../commands/kangal-review.md) before submission.

The docs skill also uses this check for its finished page.
A subsequent PR reviewer uses the same reference and can find issues missed earlier.
Each reviewer must read the text independently.

## Review check

The [docs review component](../review-components/kangal-review-docs/README.md)
runs this check within `/kangal-review`. It also includes product strings when
no Markdown file changes. Other reviewers send LANG findings to that owner.

Use the [author scope](#author-scope) to select text for the language review.
Record which parts are AI-written, human-written, or of unknown authorship.
Use the STE rule map to do the language review. Include dictionary usage, protected text, and reader meaning.
Look for duplicate or conflicting rules in new writing instructions.
Language rules belong here. Page layouts and technical contracts stay with
their named owners. Report a new copy of a language rule as a LANG ownership violation.
This includes copies that agree with this reference.

For each violation, give the location, incorrect text, rule, and corrected
version. Cite an STE rule or dictionary entry for an STE violation.
Cite the section of this file for a local LANG violation.
For reports outside the repository, identify the report section or message.

Record reviewed surfaces, source issue, applicable rules, dictionary checks,
and unresolved questions. Use `pass`, `incomplete`, `not applicable`, or
`not checked` for the language result. Use `not applicable` only when no text
is in scope, and `not checked` when the review skipped the check.
Give the reason for both.
If you are not sure whether the text obeys a required rule or dictionary entry, record `incomplete`.
Missing source access is not proof of compliance or a violation.

Use the [severity contract](kangal-common-pitfalls.md#how-to-use-this-checklist) for severity.
Use the [/kangal-review resolution policy](../commands/kangal-review.md#resolution-policy) for approval.
Builds, link checks, and automated word counts do not prove STE compliance.
