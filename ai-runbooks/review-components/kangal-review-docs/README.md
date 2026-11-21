# Kangal Docs Review Component

Review Kangal documentation as a verification gate, not as a writing helper.
This internal `/kangal-review` component owns the docs review criteria
([DOC](../../references/kangal-module-conventions.md#doc-documentation)): docs
build validity, link validity, docs/code consistency, and language review.
The [writing standards](../../references/kangal-writing-standards.md) own language rules.
[`kangal-document-module`](../../skills/kangal-document-module/SKILL.md) owns
the page template. This component is loaded by `kangal-docs-reviewer`, an internal child of
`kangal-reviewer`; do not use it
as a standalone public skill or command.

## Inputs

Review the requested docs target plus required context:

- `mkdocs.yml` for nav and site configuration
- the Markdown files under review
- for module pages, the [module documentation template](../../skills/kangal-document-module/SKILL.md#document-template)
  and its [field conventions](../../skills/kangal-document-module/SKILL.md#field-reference-section)
- docs validation scripts under
  `ai-runbooks/review-components/kangal-review-docs/scripts/` when they changed
  or when link-check behavior is under review
- the module source named in the docs header, or inferred from the docs path
- sibling tests when they clarify emitted fields
- for collection planning, shared-resource, file-identity, lazy-enrichment,
  scheduler, or CLI concurrency changes: `docs/ARCHITECTURE.md`,
  `docs/assets/collection-planning.svg`,
  `docs/assets/collection-runtime.svg`,
  `docs/assets/collection-resources.svg`,
  `docs/assets/collection-filesystem-data.svg`,
  `docs/assets/collection-filesystem-execution.svg`,
  `docs/assets/collection-unified-log.svg`,
  `docs/assets/collection-file-identity.svg`,
  `docs/assets/collection-lazy-data.svg`,
  `docs/assets/collection-lazy-concurrency.svg`,
  `docs/assets/collection-output.svg`,
  `docs/assets/filesystem-timeline-scope.svg`,
  `docs/assets/filesystem-timeline-stream.svg`, `docs/index.md`,
  `ai-runbooks/references/kangal-collection-orchestration.md` with every file
  in `ai-runbooks/references/kangal-collection-orchestration/`, and the module
  implementation/testing skills
- for module docs, these lines of the sanitized Live-Test Notes:
  "Implementation identity", "Evidence validity",
  "Data records observed", "Status/error records observed", "Emitted keys" and
  "Example provenance" (raw output is never passed), and the review manifest's
  paths changed since the Implementation identity
- for the `filesystem_timeline` module page: `docs/assets/filesystem-timeline-scope.svg`,
  `docs/assets/filesystem-timeline-stream.svg` and
  [Filesystem Timeline Documentation](../../skills/kangal-document-module/SKILL.md#filesystem-timeline-documentation)
- the [writing standards](../../references/kangal-writing-standards.md) and the
  manifest's user-facing text, including code strings and available PR text
- existing module pages only when needed for artifact context. They are not
  language standards or exceptions to the page template

If the target is only `mkdocs.yml`, review the nav/config change and still run
the build and link checks.

Severity of docs findings follows the
[severity contract](../../references/kangal-common-pitfalls.md#how-to-use-this-checklist)
(docs bullet).

## Required Validation

Run these commands from the repo root:

```bash
site_dir=$(mktemp -d "${TMPDIR:-/tmp}/kangal-mkdocs.XXXXXXXX") && { mkdocs build --strict --clean --site-dir "$site_dir"; rc=$?; rm -rf "$site_dir"; (exit "$rc"); }
python3 ai-runbooks/review-components/kangal-review-docs/scripts/check_links.py docs --external
```

If `mkdocs` is unavailable, do not install packages during review (the
change may edit `requirements-docs.txt`): report the skipped build as
residual risk and ask the user to provision the docs environment.

If `ai-runbooks/review-components/kangal-review-docs/scripts/check_links.py`
changed, also run:

```bash
python3 -m py_compile ai-runbooks/review-components/kangal-review-docs/scripts/check_links.py
```

If anything under `ai-runbooks/scripts/` or `ai-runbooks/tests/` changed, also
run the runbook test suite:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s ai-runbooks/tests -p 'test_*.py'
```

If any collection architecture SVG changed or is part of the consistency
context, validate all collection architecture SVGs:

```bash
xmllint --noout \
  docs/assets/collection-planning.svg \
  docs/assets/collection-runtime.svg \
  docs/assets/collection-resources.svg \
  docs/assets/collection-filesystem-data.svg \
  docs/assets/collection-filesystem-execution.svg \
  docs/assets/collection-unified-log.svg \
  docs/assets/collection-file-identity.svg \
  docs/assets/collection-lazy-data.svg \
  docs/assets/collection-lazy-concurrency.svg \
  docs/assets/collection-output.svg \
  docs/assets/filesystem-timeline-scope.svg \
  docs/assets/filesystem-timeline-stream.svg
```

Treat a failed MkDocs build, MkDocs warnings, and content diagnostics such as
missing local links, missing anchors, orphan footnote backrefs, or nav problems
as findings. Ignore normal MkDocs progress lines such as "Cleaning site
directory" and "Documentation built". If network access prevents external
validation, report that as residual risk and list the unverified URLs. The link
checker may print challenge-protected external links as warnings instead of
failing; include those warnings as residual risk, not broken-link findings.

## Module Template Compliance

For every module page in the review manifest, read the template and field
conventions linked above. They own the required structure; existing module
pages are quality examples, not permission to depart from that structure.
This check does not apply to architecture, contributor, index, or runbook pages.

Compare the page's heading outline with the template before checking its
content. Inspect Markdown outside fenced code blocks and the rendered headings:

- Check required sections, their names, and their order. Report extra sections,
  missing sections, and reordered sections that `kangal-document-module` does
  not permit.
- Apply only the optional-section, renaming and extra-section rules
  `kangal-document-module` states (its template, field conventions and, for
  the `filesystem_timeline` page,
  [Filesystem Timeline Documentation](../../skills/kangal-document-module/SKILL.md#filesystem-timeline-documentation)).
  Verify that each exception fits the module's evidence type and content.
- Check field heading levels against the field conventions. Logical grouping
  must not change the required level of individual field headings.

Label each violation `in-delta` or `pre-existing` as the
[severity contract](../../references/kangal-common-pitfalls.md#how-to-use-this-checklist)
defines them; in a fix review, report only violations on fix lines or on lines
they make reachable ([modes](../../commands/kangal-review.md#modes)). Do not
expand the target to unrelated module pages. A passing MkDocs build or link
check does not establish template compliance.

Include the actual section outline, the exceptions applied, and the field
heading result in the review report. A module-page review is incomplete if this
check is omitted, even when content, rendering, and links pass.

## Docs/Code Consistency

For module docs, verify the page matches the code behavior:

- header `Category`, `Default paths`, and `Source code` match the module
- the page is present in `mkdocs.yml` under the right category and sorted with
  nearby entries
- the page includes a `## References` section with relevant source, vendor,
  standards, or research links for the artifacts and behaviors the module
  documents. A page with no References section is a finding rated under the
  severity contract's docs bullet.
- module references use footnotes near the supported claims, unless the page has
  a clearly established alternative citation style. Do not treat footnotes as a
  problem, and do not ask authors to replace readable footnotes with inline raw
  URLs.
- every Kangal-defined `data.*` field the module emits is documented with its
  source and meaning under the field conventions; a source container is documented by its key
  and its known source keys, with a statement that other source keys are kept
  verbatim (a nested source key needs no entry of its own)
- documented fields the module cannot emit are removed
- the `collection_status` section has one sentence and a link to the shared
  [status record page](../../../docs/status-record.md), with the correct
  relative depth (`../status-record.md` or `../../status-record.md`), then
  "This module adds:" and only the module's own status fields. The page does
  not document the standard status fields or the shared walker and Unified
  Log key sets again, and it does not list renamed or removed keys
- every status counter on the page ends in `_emitted`, `_errors`,
  `_skipped`, `_excluded` or `_count` (or a unit such as `_ms`), and its
  meaning agrees with its suffix
- `event_time` and `event_time_desc` match the code's timestamp choice
- every record kind the code can emit (`collection_status`, `collection_error`,
  `excluded_entry`, partial and `evidence_chunk` records included), and its
  binary, timestamp, enum and raw values, are documented. The
  `collection_error` and `excluded_entry` sections link the shared status
  page and give only the module's sources (with their `source_errors` keys)
  or reasons, not the standard fields
- a record that the page calls incomplete has `evidence_partial: true`, and
  an item whose raw bytes are kept in full is not called partial
- example output is valid JSON, anonymized, and structurally consistent with the
  module's records
- caveats and "Further research needed" notes match known parser limitations

Full module-doc consistency review uses the Live-Test Notes lines listed in
[Inputs](#inputs): "Emitted keys" is the source of truth for the fields and
value types the live run emitted; "Data records observed" and
"Status/error records observed" for record kinds and `collection_status`
counters; "Example provenance" for the examples. Keys emitted only on error,
partial, chunk or out-of-range paths are checked against the module source
and tests. Compare example records, source paths, `event_time` and
`event_time_desc` with the module source.

The notes are current only when "Evidence validity" is `current` and the
manifest's paths changed since the Implementation identity (computed by
`/kangal-review`; "unavailable" is never current) include none outside
`docs/`, `ai-runbooks/` and `mkdocs.yml` (module docs written after the live
test do not invalidate them). If the notes are missing
or not current, compare the docs with the module source and tests instead and
record the missing or stale inventory as residual risk, not a finding: full
docs/code consistency still needs a current live test. Do not run live testing
from this review component; `kangal-live-test-module` remains a separate
pre-review step.

On every review of the `filesystem_timeline` module page, whether or not
orchestration changed, verify that it documents every item in
`kangal-document-module`'s
[Filesystem Timeline Documentation](../../skills/kangal-document-module/SKILL.md#filesystem-timeline-documentation)
list, and that it states that collection is live and non-atomic, cannot
recover deleted files, belongs to `all`, can create millions of records and
multiple gigabytes, and needs root plus Full Disk Access for best coverage. Its
example is anonymized real output from the root + Full Disk Access run, or a
partial run's real records with its residual risk stated
([partial-run rule](../../skills/kangal-build-module/SKILL.md#live-evidence-and-privileged-runs));
a fixture-derived example appears only under the approved fallback, labelled
as such. Its scope and stream diagrams meet the filesystem-timeline diagram
criteria below.

For runbook docs such as `docs/CONTRIBUTING.md` and `ai-runbooks/`, verify they
point to `/kangal-review` as the single pre-PR and final review gate.

For collection planning, shared-resource, file-identity, lazy-enrichment,
scheduler, or concurrency changes, compare code, public architecture prose, all
architecture diagrams, CLI concurrency text, the orchestration contract (its
core and every provider file), and the module skills. Verify that they agree on all of these
points:

- every selected plan is pure and validated before acquisition;
- each module declares at most one blocking live source, the planner rejects a
  filesystem plus Unified Log declaration before acquisition, and one separate
  cohort exists per selected live source;
- lazy services can coexist with one blocking live source and do not create a
  cohort, worker, or extra module permit;
- `Run` stays small and exposes only typed planned resources;
- the file-identity/SHA-1 view matches the concrete `Run.SHA1`,
  `SHA1Handle.Observe`/`Digest`, and `FileReference` API and the orchestration
  contract's file-identity file, without implying that retained analyst-facing
  symlink metadata itself authorizes traversal;
- the lazy-enrichment data view matches the concrete typed code-signing,
  notarization, and bundle handles, and shows that no artifact bytes or records
  enter `Run` or a completed cache;
- the lazy-enrichment concurrency view shows file-request coalescing before one
  shared bounded command gate, bundle command calls that do not share results,
  synchronous caller-owned commands, independent waiter cancellation, and no
  service worker or extra module permit;
- every live consumer remains a visible module with one ordinary permit;
- pending consumers have no goroutine or permit, and cohorts are admitted
  atomically rather than as execution units;
- a positive limit smaller than a cohort fails before work, while `0` is
  unlimited;
- resource construction pre-registers every bounded consumer queue, source
  `Prepare` makes or verifies subscriptions as ready without reading the source,
  modules do not attach or signal readiness inside `Stream`, and the named
  orchestration-owned worker for each healthy selected source starts only after
  every consumer in its cohort reaches the scheduler-owned Stream-call boundary;
- source coordinators and their bounded filesystem readers do not consume module permits;
- candidates use bounded live streams with back-pressure, not a full in-memory
  catalog or disk spool;
- the filesystem views match the concrete `Run.Filesystem`,
  `FilesystemHandle.Consume`, `FilesystemCallbacks`, `FilesystemCandidate`,
  `FilesystemCoverageError`, and `FilesystemSummary`
  APIs and show Darwin-only execution, root discovery in source `Run`, one
  queued `getattrlistbulk` traversal per root, four readers with separate 64 KiB
  buffers, serial coordinator routing, capacity-16 parent descriptor caching,
  identity checks, ancestor-cycle reporting, explicit pending-list memory growth,
  internal field availability, every supported metadata key with `null` for an
  unavailable value, valid zero-value handling, invalid zero write-generation
  handling, `FSOPT_RETURN_REALDEV` physical-device semantics versus logical
  APFS device values from `stat`, APFS directory link-count semantics,
  successful fallback type
  recovery with the `getattrlistbulk+fstatat` source and original diagnostic,
  failed and identity-mismatched fallback metadata preservation, unspecified
  entry order, fixed module queues, immediate routing, bounded pressure/issues,
  and inline module parsing;
- every filesystem candidate exposes the complete walker observation, every
  module record made from it includes that observation, and the module owns
  safe file opening, before/after integrity checks, parsing, and SHA-1 over the
  bytes that it reads;
- filesystem pruning is interest-specific and descends when any selected route
  needs a subtree; directory symlinks are not followed, matching symlink and
  non-regular entries remain evidence without provider target reads, npm
  package-slot target-manifest handling is explicit and safe, its unwalked
  target packages remain counted partial evidence, and reachable non-followed
  links remain counted without making npm or timeline status partial by
  themselves;
- the timeline view documents startup-disk mount-family scope, visible excluded
  mount boundaries, validated Data-side firmlink duplicate suppression, unique
  Data path inclusion, scope-control failures, complete streamed non-symlink
  coverage errors, one `fstat` per opened directory, rare child classification `fstatat`, and
  the metadata-only no-enrichment contract;
- the npm view uses local `node_modules` anchors and structural package slots,
  includes undeclared nested installed packages on real traversed paths, keeps
  parsing out of the provider, routes a non-directory direct scope container
  once without target or child expansion, does not depend on candidate order,
  retains no private walk or full package graph, preserves complete
  observations and the complete manifest, prevents source keys from replacing
  collector evidence, uses lowercase SHA-1, and documents both coverage
  boundaries with `scope_containers_emitted` and
  `unexpanded_package_links_emitted`;
- the Unified Log view matches the concrete planned handle and shows one command
  with a fixed whole-second boundary derived from the snapshot, one bounded line
  read and decode, interest routing,
  fixed-capacity queues, scoped trailer/counter semantics, terminal summaries,
  detachment, and last-consumer process cleanup; and
- failure, early exit, and cancellation detach or unblock consumers without
  stopping independent modules; preparation failure still admits dependent
  modules for status/partial evidence and does not start the failed worker.

Render every architecture diagram through MkDocs at normal content width and
inspect the rendered result. Reject clipped or overlapping text, crossed or
ambiguous arrows, meaning conveyed only by color, or a diagram without one
clear reading direction. Text must remain comfortably readable at normal
MkDocs content width; do not rely on tiny labels to carry contract details. The
planning diagram must stop at the immutable execution plan. The scheduling,
shared-resource, and output diagrams are concurrent views of execution and
must not imply that output begins only after modules finish. The scheduling
diagram must distinguish concurrent source preparation, pending work,
module-permit control, the Stream-call boundary, and permit release. The
shared-resource diagram must distinguish healthy and failed preparation,
bounded candidate flow, consumer detachment, and the lazy-enrichment handoff.
The filesystem data diagram must show `getattrlistbulk` batches, complete
metadata observations with every supported key, `null` for unavailable values,
and valid zero values, plus policy matching, immediate candidate routing, and
unspecified order. It must show that modules emit all
walker data and own safe file reads, before/after integrity checks, parsing, and
SHA-1 over owned bytes. It must not imply a full catalog, disk spool, file bytes
on `Run`, stable entry order, or implicit target traversal. The filesystem
execution diagram must show no disk I/O in `Plan` or `Prepare`, atomic
ordinary-permit admission, root discovery and walk start in `Run`, one explicit
worker outside the module limit, inline consumption, bounded back-pressure,
detachment before permit release, and last-consumer cleanup.
The filesystem-timeline scope diagram must have one clear top-to-bottom flow.
It must distinguish in-scope startup-disk paths from visible no-descent mount
and firmlink boundaries. The filesystem-timeline stream diagram must show one
capacity-64 route, immediate entry and coverage output, one terminal status,
and no catalog, content buffer, enrichment, or spool. Do not combine these two
different concerns into one crowded diagram.
The file-identity/SHA-1 diagram must distinguish observation from digesting,
two caller-specific references from their shared comparable identity, one
streaming read from context-aware waiters, bounded compact cache/fan-out, and
separate symlink, mutation, and cancellation exits. It must not imply a hidden
worker, extra module permit, retained file bytes, implicit symlink traversal, or
that SHA-1 proves authenticity.
The lazy-enrichment data diagram must separate file enrichment from bundle
metadata. It must show that safe observation is required for file signing and
notarization, while the SHA-1 digest request is optional. The
lazy-enrichment concurrency diagram must show duplicate waiters before the
shared command gate, the exact bound, synchronous command ownership, slot
release, and why no module-limit cycle exists. Neither diagram can imply a
background worker, an unbounded request queue, full-plist retention, or
in-flight/completed result sharing for directory-bundle assessments. The
Unified Log diagram must show that records stream during the command, not
after a full scan. It must not imply that `Run` stores entries, that the focused
consumer receives every broad-log line, that a broad trailer is a device count,
or that either module owns a second command or parser. The output
diagram must describe the `collect` path and show one configured writer rather
than implying simultaneous fan-out to every output strategy; `show` emits
directly and must not be depicted as using `recordsCh`.

## Language Review

Run the [LANG review check](../../references/kangal-writing-standards.md#review-check)
for text within the [author scope](../../references/kangal-writing-standards.md#author-scope).
Include code strings even when no docs
change. Include available PR text and the review report itself.
Record missing PR text that AI will write as a pending author check. Do not report it as reviewed.
Review the draft text before submission and the final PR text after creation.

Look for copies or conflicts in new writing guidance. Record each remaining
instruction as an owner link, a required format, or a technical contract.
Keep language rules in the shared reference. Keep forensic content checks here.

## Analyst Readability and Interpretation

Review the page as if you are a security engineer using Kangal during an
incident. The doc must quickly answer:

- what evidence the module collects
- where the evidence comes from
- what the records can prove, suggest, and not prove
- which fields are primary pivots
- which timestamps, identifiers, and derived values need caveats
- what status, partial, malformed, error, or linked records mean

Report a finding when the doc is technically present but hard for a human to use:

- The opening description starts with implementation details instead of artifact
  meaning, source, investigative value, and main caveats.
- Field descriptions only restate the source key and do not explain how an
  analyst should interpret or pivot on the field.
- A claim about forensic meaning, retention, schema behavior, or abuse value is
  uncited, overconfident, or not supported by the listed references.
- Weak or derived evidence is not labeled as approximate, user-controlled,
  stale, fallback, convenience, or correlation-only where applicable.
- The doc does not distinguish durable artifact evidence from Kangal-derived
  summaries or convenience fields.
- Example output is structurally inconsistent with the module, or omits the
  record kinds needed to understand the module's output.
- When current Live-Test Notes are present, example output has no matching
  "Example provenance" line in them.
- Status/error/malformed/partial records are emitted by code but not explained
  in a way that prevents "collection failed" from being mistaken for "nothing
  found."

For language findings and review evidence, use the
[LANG review check](../../references/kangal-writing-standards.md#review-check).

## Output

Report the LANG result and evidence from the shared reference.
For each issue, report:

1. exact file:line reference, or command name for build/link failures
2. problematic text, link, nav entry, or command output summary
3. why it is wrong or risky
4. the specific fix

If no issues are found, state that MkDocs built successfully, link validation
passed, and which docs, source files, live-test artifacts, references,
readability checks and module page outlines were reviewed for consistency.
