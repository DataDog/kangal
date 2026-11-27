---
name: kangal-document-module
description: Write analyst-facing documentation for a Kangal module following MkDocs conventions, live-output evidence, and the Kangal documentation quality bar. Use when the user asks to document a module, write docs, add module documentation, or improve module docs. This is step 4 in the module development flow after kangal-live-test-module.
---

# Document a Kangal Module

Read and use the [writing standards](../../references/kangal-writing-standards.md) before
you write user-facing text. Do its author check before you send the result.

## Prerequisites

- Module is implemented and tested (skills 1-3 completed)
- Live-Test Notes in `.kangal/live-test-notes.md` from an executed
  `kangal-live-test-module` run, including "Emitted keys", "Status/error records
  observed", and "Residual risk"; and at least one anonymizable record from the
  real run. Without an executed run, stop or defer (build-module). Notes that
  a later fix made stale follow the Field Reference fallback.
- Gather and read authoritative sources before writing: vendor/source-code
  references, standards, man pages, schema docs, or forensic research that
  explain the artifact path, schema, field meanings, retention, and forensic
  interpretation. Unsupported claims must be removed or marked "Further
  research needed."
- Use existing module pages only for artifact context. Their prose is not a
  language standard. Use the [writing standards](../../references/kangal-writing-standards.md)
  for language, this skill for page structure, and
  [FIELD](../../references/kangal-module-conventions.md#field-field-naming) for field shape.
- `docs/CONTRIBUTING.md` — maturity tags, module interface, and conventions
- The review criteria for docs are in the
  [docs review component](../../review-components/kangal-review-docs/README.md): docs/code consistency, analyst
  readability, references and module template compliance. This skill owns the page template; that README
  owns the review procedure
  ([DOC](../../references/kangal-module-conventions.md#doc-documentation)).

## Documentation File Location

Mirror the module source path under `internal/modules/` into `docs/`, replacing
`.go` with `.md`. Use the source filename/path, not the module `Name()` value
such as `safari_history`. Existing pages named otherwise (for example
`system/launch_items.md` for `launchd.go`) keep their path:

```
docs/
├── browser/
│   ├── safari/
│   │   ├── history.md
│   │   └── downloads.md
│   └── chrome/
│       └── history.md
├── system/
│   └── launch_items.md
└── packages/
    └── npm.md
```

## Document Template

Use this exact structure. Fill in every section.

````markdown
---
new: true
---
# <Module Display Name>

**Category**: <Category><br>
**Evidence type**: <evidence type><br>
**Default paths**: `<path1>`, `<path2>`<br>
**Source code**: `internal/modules/<category>/<package>/<file>.go`<br>
**Last updated**: <YYYY-MM-DD>

<Optional slot: only for a module in `largeOutputModules` in
`internal/cli/list.go`. Put exactly one large-output warning here, after the
header and before `## Description`. Use the text of the `kangal list` note.
Put all other size facts for the module in this one admonition.>
!!! warning "Large output"
    `fsevents`, `unifiedlogs` and `filesystem_timeline` can write tens of GB.
    Keep compression on (do not use `--no-compression`) or send the output
    with `--tcp`.

## Description

### Evidence context

<Explain what creates the artifact and what it can tell a forensic investigator.
Use at most three short paragraphs. Use one when possible.>

### What Kangal collects

<Explain what the module reads or transforms and what information one record contains.
Use at most three short paragraphs. Use one when possible. Include a known collection gap
only when the reader needs it to interpret the evidence correctly.>

## Tables used
<For SQLite modules — list tables, aliases, joins. For non-SQLite, rename/omit this section.>

## Record kinds

### `<emitted kind>`

<Use the exact emitted kind. Give the information that one record contains and when the module emits it.
Use one or two sentences. Include every kind the source and tests can emit.
Give the discriminator that the code uses, or explain that it emits none. Keep field
definitions and detailed status conditions in Field reference.>

### `collection_status`

The last record of the module. It uses the standard fields of the [status record](<../ per directory level>output/status-record.md).

This module adds: <each status field that the module adds, as a link to its
Field reference entry, for example [`data.parse_errors`](#dataparse_errors)>.

## Data formatting

<Describe any special formatting applied to data types:>
<- Binary data (OUT-6), and stand-ins with `<container>_values` for leaves inside a source container (FIELD)>
<- Timestamps (FIELD `_time` + `_raw`): the source epoch and unit (OUT-8), and the>
<  out-of-range case (OUT-2: a year outside 0–9999 or NaN/±Inf)>
<- Enums and bitfields (OUT-8): the raw code in `<name>` plus `<name>_label`>
<- Any other transformations>

## Field reference

<Document every Kangal-defined key in Live-Test Notes "Emitted keys", plus every key the code emits only on other paths (error, partial, out-of-range, `_values`), and no key the module cannot emit. Document a module-written chunk record from an existing cap (BOUNDS). Output-writer `evidence_manifest` and `evidence_chunk` records are not module keys: link the output guide section `docs/guide/output.md#large-output-records` instead.>
<Document a source container by its key and its known source keys, and state that other source keys are kept verbatim; a nested source key needs no entry of its own.>
<Place related fields next to each other. Define shared fields once.>

### `event_time`

**Source:** Derived — <source>

<Explain the selected time, its unit or format where needed, and its meaning.>

### `event_time_desc`

**Source:** Derived

<Explain the time label.>

### `data.<field_name>`

**Source:** <Artifact and source field, or Derived — method>

<Explain the field's meaning and use in analysis. Explain when the module includes the field. Give units, missing or null values, and structure only when needed for interpretation.
Use a table in this field section when it helps compare values or conditions.
Do not add a type annotation, duplicate field inventory, or example block here.>

<Repeat for every Kangal-defined field. Define shared fields once and explain
any differences between record kinds in that definition.>

## Retention period
<How long macOS retains this artifact, if known. Omit if not applicable.>

## Example output

<Give the record kind and known provenance. Identify the example as a full record or an excerpt. Identify missing evidence.>

```json
<one full main evidence record, anonymised from verified output>
```

<Add another example only for a different record shape that helps
an investigator. Status examples are optional. Keep all examples in this section.>

## References

<Required, and always the last section. Cite every source used to support
artifact location, schema, field semantics, retention, and forensic
interpretation. Use footnotes in the body near the claims they support, then
list the full links here.>

[^1]: [Author or project, Title](https://example.com/source) — <what this source supports>
````

The template summarizes these rules, and the linked rules win:
[FIELD](../../references/kangal-module-conventions.md#field-field-naming),
[OUT-2](../../references/kangal-module-conventions.md#out-2-event-time),
[OUT-3](../../references/kangal-module-conventions.md#out-3-record-kind),
[OUT-4](../../references/kangal-module-conventions.md#out-4-terminal-status-record),
[OUT-6](../../references/kangal-module-conventions.md#out-6-raw-evidence),
[OUT-7](../../references/kangal-module-conventions.md#out-7-errors-as-evidence),
[OUT-8](../../references/kangal-module-conventions.md#out-8-faithful-values) and
[BOUNDS](../../references/kangal-module-conventions.md#bounds-limits). Do
not copy these links into `docs/`; they resolve only from this skill.

## Section-by-Section Guidance

### Frontmatter Maturity Tag

Choose based on current state:

| Tag | When to use |
|---|---|
| `alpha: true` | Code is new, hasn't been locally tested against raw output |
| `beta: true` | Parsing tested, documentation needs accuracy review |
| `new: true` | Code and docs up to date, not tested at scale |
| (no tag) | Stable, tested at scale |

Because this skill runs after live testing, use `new: true` for a new module
whose code, docs, and live-output example are up to date but not yet tested at
scale. Use `alpha: true` when documentation is drafted before data-bearing
live output exists, including the approved fixture fallback below, and surface
that as residual risk.

### Evidence Type

Describe the primary data source format:

- `SQLite` — for database artifacts
- `plist` — for macOS property list files
- `plist + filesystem` — for plists combined with file metadata
- `JSON` — for JSON configuration files
- `Directory enumeration` — for listing installed items
- `Live filesystem metadata enumeration` — for a streamed namespace inventory
  such as `filesystem_timeline`
- `Log file` — for text-based logs
- Combine as needed: `SQLite + plist`, `launchd plist + filesystem + codesign/notarization`

### Description Section

Use the two template subsections: **Evidence context** and **What Kangal collects**.
Each has at most three short paragraphs. Use one when possible. Write for forensic
investigators. Explain the artifact, the evidence it contains, and what one
output record contains. Include implementation details only when needed for interpretation.

Assume an administrator run. Do not add the usual access instructions or an
open-ended caveat list. Identify a known collection gap in the collection subsection
when the reader needs it to interpret the evidence correctly. Put field-specific limits under the
field. Keep important limits from the specification and Live-Test Notes in those locations. Do not remove these limits to decrease page length.

### Analyst Readability Bar

Use the [writing standards](../../references/kangal-writing-standards.md#reader-and-meaning)
when you write the required content above. Before you send the page, complete the
[author check](../../references/kangal-writing-standards.md#author-check).
Use the [docs review procedure](../../review-components/kangal-review-docs/README.md#language-review)
for the final review.

### Field Reference Section

**Document every Kangal-defined field** in the Live-Test Notes "Emitted keys"
line. That inventory is the minimum: also document every
key the code emits only on paths a live run rarely hits (`parse_error` and
other `<stage>_error` keys, raw-evidence keys, out-of-range `_error`,
`<container>_values`), taken from the module source and tests. The module
keeps each value whole. A `_truncated` key exists only where an existing cap
still cuts a value (BOUNDS); document it as a known gap, and remove the line
when the cap goes. Document a
source container by its key and its known source keys, and state that other
source keys are kept verbatim; a nested source key needs no entry of its own.
Document a file object as one `data.file` or `data.<role>_file` entry with a
one-line meaning and a link to the shared
[file metadata object](../../../docs/output/record-schema.md#file-metadata-object)
section; do not repeat its keys.
Remove a documented field the module cannot emit.

#### Status record fields

The [status record](../../../docs/output/status-record.md) page,
`docs/output/status-record.md`, owns the standard status fields and the
`collection_error` and `excluded_entry` fields. The tables in its
[Filesystem walker status keys](../../../docs/output/status-record.md#filesystem-walker-status-keys)
and [Unified Log status keys](../../../docs/output/status-record.md#unified-log-status-keys)
sections own the walker and Unified Log key sets. The module page does not
repeat them. Its sections for these three kinds each give one sentence
and a link to that section (`../output/status-record.md`, or
`../../output/status-record.md` one level deeper). Then they list only
the module's own status fields (each in Field reference), its sources with
their `source_errors` keys, or its reasons. Call a record incomplete only
when it has `evidence_partial: true`.

Give Full Disk Access to "the app that starts Kangal (the terminal app, or
the EDR agent)", never to Kangal.

The notes are current only when "Evidence validity" is `current` and
`kangal_fix_diff "<Implementation identity>" --name-only` (after
`. ai-runbooks/scripts/kangal-checks.sh`; exit 2 is never a pass) lists no
changed path outside `docs/`, `ai-runbooks/` and `mkdocs.yml`. Otherwise
compare the fields with the module source and tests instead, and state the
stale inventory as residual risk in the Description and the handoff. For each
field:

```markdown
### `data.<field_name>`

**Source:** <Artifact> — `<table.column>`, `<plist key>`, or Derived — <method>

<Explain the meaning and use in analysis. Explain when the module includes the field. Add units, value mappings, or missing/null distinctions where needed.>
```

**Formatting conventions:**
- Use `###` and the exact field path in code formatting for each field heading.
- Use the bold **Source:** label. Give the table column, plist key, or derivation.
- Define each field once. Explain record-kind differences in that definition.
- Do not add type annotations or field-inventory tables.
- Tables in a field section can compare values, flags, or conditions.
- Do not put example blocks under individual fields. Keep examples at the end.
- Explain derived values and what is available only in the source field.
- If a field needs further research, add: `<span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span>`

For a source container, explain its known keys and how the module keeps other source keys. Nested source keys do not each need a field heading.
Do not turn source keys into Kangal-defined fields. Group related fields by
placing them next to each other; keep every field heading at `###`.

### Example Output Section

Use one full main evidence record from live testing (skill 3). Add another
example only when a different record shape helps an investigator understand the
output. Status examples are optional. Explain other shapes in Record kinds and
Field reference. Keep every example in Example output, at the end of the page.

Start each example with a short caption that identifies the kind, full record
or excerpt, and provenance. Identify known omissions and evidence gaps. Do not fill
missing fields with invented values to make an excerpt look full. Anonymize PII:

- Replace real hostnames, including hostnames inside values, with `john-mac`
- Replace real usernames with `john.doe`
- Replace real URLs/paths with plausible examples
- Replace UIDs, GIDs, and generated UUIDs with plausible values
- Replace serial numbers, device identifiers, tokens, keys, and credentials
- Replace hashes of personal data (for example a SHA-1 of a user file) with a
  plausible hash of the same length
- Keep data structure and types intact

Format each record as one indented JSON object in its own fenced code block.

Then write the "Example provenance" line in `.kangal/live-test-notes.md`
([schema](../../references/kangal-build-module-research.md#live-test-notes)):
for each example record, the live `record_kind` it was anonymized from, or
`fixture` with the decision ID from the "User decision" line. Write no values.

Do not present a unit-test fixture, hand-written JSON, or schema example as
live forensic evidence. When a real root + Full Disk Access run, or the
partial run, emitted only status/error records, follow
[`kangal-build-module` Phase 3](../kangal-build-module/SKILL.md#live-evidence-and-privileged-runs)
(also when this skill runs standalone): check for a code defect first, then ask
the user, unless the "User decision" line already records the answer. In a
standalone run, this skill then writes the "Synthetic documentation fallback"
and "User decision" lines. When no live run executed,
stop or defer as that section says. Only
after the user approves the fallback, record the source of the real status/error record
in the Live-Test Notes. Label the data example as fixture-derived. Keep
`alpha: true`. This is especially important for `filesystem_timeline`, where
an invented sample can hide source-specific `null` fields and scope failures.

### Filesystem Timeline Documentation

For `filesystem_timeline`, document these items in addition to the standard
template, in the large-output warning (the size and `all` group facts) and in
its three permitted extra sections: `## Collection scope` and
`## Collection and record flow` after Description (the two diagrams), and
`## Forensic interpretation` after Field reference (the docs lane checks
every item on each review of this page, per
[Docs/Code Consistency](../../review-components/kangal-review-docs/README.md#docscode-consistency)):

- state that this is a live metadata inventory, not an atomic snapshot,
  historical event log, deleted-file recovery method, or disk image;
- warn that the automatic `all` group includes it and can produce millions of
  records and multiple gigabytes;
- state the root plus Full Disk Access requirement;
- explain that denied paths are coverage evidence. A path that macOS protects
  is an `excluded_entry` instead
  ([Paths that macOS protects](../../../docs/output/status-record.md#paths-that-macos-protects));
- show separate readable diagrams for startup-disk mount/firmlink scope and
  bounded entry/error/status streaming;
- document `filesystem_entry`, `coverage_error`, `excluded_entry`, and `collection_status`,
  including every nested observation and coverage field and every status
  field that the module adds;
- distinguish the bounded status issue sample
  ([orchestration contract](../../references/kangal-collection-orchestration/filesystem.md#darwin-filesystem-streaming))
  from the complete streamed non-symlink coverage-error records;
- explain that a mount or validated duplicate firmlink is a visible boundary
  entry with no timeline descent, while unique Data paths remain in scope;
- explain one `fstat` per opened directory and the rare
  `getattrlistbulk+fstatat` child-type fallback;
- explain that bulk `FSOPT_RETURN_REALDEV` device values identify the physical
  backing volume and can differ from logical APFS device values returned by a
  separate `stat` command;
- document `null` as unavailable, zero as valid, unspecified output order, the
  four raw/formatted timestamps, and modification-time event selection; and
- list the deliberate v1 exclusions: file content, SHA-1, signing,
  notarization, bundle parsing, owner-name resolution, ACLs, xattrs, allocated
  size, alternate forks, and per-entry metadata repair.

### References

`## References` is required and is the last section. Cite each source with a
footnote such as `[^1]` next to the claim or field meaning that it supports.
Keep each reference short: author or project, clear linked title and its use in the page. Keep evidence interpretation in the body; do not repeat it here.
Prefer vendor or upstream source code, standards, Apple documentation, man
pages, and forensic research; Kangal's own source is not evidence for artifact
semantics. When a claim cannot be sourced, keep the exact artifact field in the
`Source:` line and add the "Further research needed" chip. The review
criteria are in
[Docs/Code Consistency](../../review-components/kangal-review-docs/README.md#docscode-consistency).

```markdown
[^1]: [Author or project, Title](https://example.com/source) — <what this source supports>
```

## Register in mkdocs.yml

After creating the documentation file, add it to the `nav` section in `mkdocs.yml` at the project root. Without this, the page will not appear in the site navigation.

Find the category section under `Modules` in `nav` and add the new entry in alphabetical order within that section:

```yaml
nav:
    - Overview: index.md
    # ...
    - Modules:
      # ...
      - Browser:
        - Chrome History: browser/chrome/history.md
        - Safari Downloads: browser/safari/downloads.md
        - Safari Extensions: browser/safari/extensions.md
        - Safari History: browser/safari/history.md
        - Safari Notifications: browser/safari/notifications.md
        - <New Module Name>: browser/<subcategory>/<module>.md    # <-- add here
      # ...
      - Packages:
        - npm: packages/npm.md
      - System:
        - Launch Items: system/launch_items.md
        # ...
    - Contributing:
      # ...
```

**Rules:**
- The nav label is the human-readable display name (e.g., `Safari History`, `Launch Items`, `npm`)
- The path is relative to `docs/`
- If the category section doesn't exist yet, create it under `Modules` in the nav, with the name of the module's `Category()` value
- Keep entries alphabetically sorted within each category section

## Verification Checklist

- [ ] Frontmatter has appropriate maturity tag
- [ ] Header section complete (Category, Evidence type, Default paths, Source code, Last updated)
- [ ] Description has Evidence context and What Kangal collects, with at most three short paragraphs each
- [ ] Caveats match the specification's residual risks and the Live-Test Notes gaps
- [ ] Every Kangal-defined "Emitted keys" path and every error-path key the code can emit is documented with its source and meaning; each source container with its key, its known source keys and the verbatim statement; no field the module cannot emit (or the stale-notes residual risk is stated)
- [ ] `## Record kinds` covers every kind the code can emit (data, `collection_status`, `collection_error`, `excluded_entry`, partial, a module-written chunk record from an existing cap, and any other); their sections follow [Status record fields](#status-record-fields); Field reference explains how the module's status fields identify failed collection and empty results
- [ ] Enum/bitfield `_label` and out-of-range timestamp `_error` keys are documented when emitted
- [ ] Example output uses real (anonymized) data from a root + Full Disk Access live test, a partial run's real records with its residual risk stated, or the approved fallback (labelled fixture, `alpha: true`, with the real status/error record identified in the Live-Test Notes), and states its provenance, with the "Example provenance" line written
- [ ] Field names and `event_time_desc` follow FIELD and OUT-2 in `ai-runbooks/references/kangal-module-conventions.md`
- [ ] Section order follows the template, with `## References` last
- [ ] A module in `largeOutputModules` has exactly one `!!! warning "Large output"` admonition, after the header and before `## Description`; other modules have none there
- [ ] Example output is valid JSON
- [ ] File placed at correct path under `docs/`
- [ ] Entry added to `nav` in `mkdocs.yml`
- [ ] Markdown renders correctly (check headings, code blocks, tables)
- [ ] The [required validation](../../review-components/kangal-review-docs/README.md#required-validation) commands pass, or a missing `mkdocs` is recorded as residual risk, and the page meets that README's consistency, readability and template-compliance criteria
- [ ] No PII in example output
- [ ] Claims cite footnoted sources or carry the "Further research needed" chip
- [ ] No fixture or synthetic JSON is presented as live evidence; without an executed live run, documentation stops or defers; status/error-only output needs the approved fallback (build-module)
- [ ] Filesystem timeline docs show separate scope and stream diagrams and warn about `all`, output volume, live/non-atomic limits, permissions, and no enrichment

## Next step

Documentation is complete. Run `/kangal-review` before opening the PR and as the
final gate. It invokes the internal docs validation lane and reviews module code
and docs together before the PR is marked ready.
