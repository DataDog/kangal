# Contributing

Thank you for contributing to kangal. This page tells you which path to use for
your change, what reviewers expect, and how to build, test, and document a
module.

## Choose your path

| Change | Start with |
| --- | --- |
| New collection module | A pull request, built with the AI module workflow |
| New feature, architecture change, or large change | An issue |
| Bug | A bug report issue, or a pull request with the fix |
| Small fix (typo, documentation, small bug fix) | A pull request |
| Security vulnerability | An email to [security@datadoghq.com](mailto:security@datadoghq.com). Do not open a public issue. |

Before you start, search the open
[issues](https://github.com/DataDog/kangal/issues) and
[pull requests](https://github.com/DataDog/kangal/pulls). Someone can already be
working on the same change.

### New collection modules

Open a pull request directly. You do not need an issue first.

We recommend the guided AI workflow, `/kangal-build-module`. It researches the
artifact, implements the module, writes tests, runs a live test, writes the
documentation page, and runs `/kangal-review`. See
[Writing a New Module](#writing-a-new-module).

You can also write a module without AI tools. The requirements are the same:

- `/kangal-review` passes, or the module meets the same forensic, Go, and
  documentation checks.
- The module never modifies the source artifact.
- The module captures all fields dynamically and never silently drops evidence.
- The module has unit tests and a documentation page under `docs/`.

Open an issue first if the module needs changes outside its own package, for
example to collection orchestration, shared resources, the record schema, or a
new dependency. These are architecture changes.

### New features, architecture changes, and large changes

Open a
[feature or change request](https://github.com/DataDog/kangal/issues/new?template=feature_request.md)
first. Describe the problem, the goals, and the non-goals. Wait for a
maintainer to agree on the approach before you write the code. This prevents
work that cannot be merged.

### Bugs

Open a
[bug report](https://github.com/DataDog/kangal/issues/new?template=bug_report.md).
Include the kangal version, the macOS version, the exact command, and the `-v`
log output. If you already have a fix, you can open a pull request directly and
link the bug report.

## Pull Requests

1. Fork the repository, or create a branch if you have write access.
2. Create your branch from `main`. Name it `<type>/<description>`, for example
   `feat/safari-cookies` or `fix/timeout-handling`.
3. Make your changes. Add or update tests for new behavior.
4. Run `make test` and `make lint`.
5. Open a pull request. Use a
   [conventional commits](https://www.conventionalcommits.org/) title, for
   example `feat: add safari_cookies module` or `fix: correct timeout handling`.
6. Complete the pull request template. For a module, include the
   `/kangal-review` result and the readiness state (`review-ready` or
   `merge-candidate`).

A maintainer must approve each pull request before it is merged.

## Evidence and Privacy

Kangal output can contain personal and sensitive data. Do not put real
collection output, host data, usernames, or credentials in issues, pull
requests, test fixtures, or documentation. Use synthetic or redacted examples.

## Security

Report security vulnerabilities to
[security@datadoghq.com](mailto:security@datadoghq.com). Do not report them in
public issues or pull requests.

## License

By contributing to this repository, you agree that your contributions are
licensed under the repository's
[LICENSE](https://github.com/DataDog/kangal/blob/main/LICENSE) file (Apache
License 2.0).

## Build & Run

```bash
make build          # produces ./kangal with git hash embedded as version
make build-universal # produces ./kangal-darwin-universal (Intel + Apple Silicon)
```

### Profiling `collect`

Build the developer-only profiling binary when investigating CPU, allocation,
blocking, mutex-contention, or scheduler costs in the real collection path:

```bash
make build-profile # produces ./kangal-profile
```

The profiling binary is optimized like the normal binary but exposes additional
file-based profiling flags. Set exactly one flag per run:

```bash
./kangal-profile collect \
  -m chrome_history \
  -o /dev/null \
  --no-compression \
  --cpuprofile /tmp/kangal-cpu.pprof
```

Available flags are `--cpuprofile`, `--memprofile`, `--blockprofile`,
`--mutexprofile`, and `--trace`. `--memprofile` records cumulative allocations.
The blocking profiler samples approximately one event per 100 microseconds
spent blocked, and the mutex profiler samples one in ten contention events.
Profile paths must not already exist; files are created with owner-only
permissions. A profile path and `collect --out` must identify different files.
Profiling `collect` with file output requires an explicit `--out`; use
`/dev/null` when only the profile is needed. Add `--no-compression` when the
profile must exclude gzip work. Omit it when profiling the production output
path. TCP output does not require `--out`.

Use the exact profiling binary to symbolize pprof data:

```bash
go tool pprof -top ./kangal-profile /tmp/kangal-cpu.pprof
go tool pprof -http=localhost:0 ./kangal-profile /tmp/kangal-cpu.pprof
go tool pprof -tags ./kangal-profile /tmp/kangal-cpu.pprof
go tool pprof -top -tagfocus=stage=collector ./kangal-profile /tmp/kangal-cpu.pprof
go tool pprof -top -tagfocus=stage=writer ./kangal-profile /tmp/kangal-cpu.pprof
```

Open runtime traces separately:

```bash
go tool trace /tmp/kangal-trace.out
```

Run different profile types in separate invocations so their overhead does not
distort one another. Use the normal `kangal` binary, without profiling enabled,
for elapsed-time baselines.

Most modules read protected system databases, so run as root for full output:

```bash
sudo ./kangal show chrome_history -v
```

## Testing Your Output

Preview results in the terminal with `show`:

```bash
./kangal show chrome_history
```

To inspect debug and verbose logging without the JSON output cluttering the view, redirect stdout to `/dev/null` — this isolates stderr so you only see the debug messages:

```bash
./kangal show chrome_history -v 1>/dev/null
```

To test TCP output, configure a local JSONL receiver on a port of your choice.
The following example uses port `9000`:

```bash
./kangal collect -m chrome_history -t 9000 -v
```

The receiver gets the module records, the manifests and the `kangal_debug`
records. `-v` also prints the log lines on stderr.

!!! note "Local receiver"
    Start the receiver before this command. Use a receiver that you control,
    because collection records can contain personal and sensitive data.

Always compare your output against other forensic tools. Your module should produce **equal or more** events — other collectors sometimes filter records. Fewer events means you may be missing data.

## Writing a New Module

We recommend using an agentic AI tool (Claude Code, Cursor, etc.) to scaffold and build forensic collectors — it handles boilerplate well and speeds up iteration. That said, **do the research first**.

The recommended flow is to start the guided build workflow:

```text
/kangal-build-module <ticket, URL, pasted context, or direct module request>
```

`/kangal-build-module` clarifies the request until it identifies one bounded
artifact, performs source and local-host research, and interviews you through
the forensic decisions needed to approve a module specification. It then
follows the existing implementation, test, live-test, and documentation skills.
It finishes by running `/kangal-review`, assigning a readiness classification,
and presenting an unstaged local diff. It does not commit, push, or open a PR by
default.

The final `/kangal-review` gate reviews code and docs together: forensic
soundness, Go quality, documentation accuracy/readability, and Kangal-specific
checks such as privileged-read/symlink safety and registry/schema conformance.
The forensic review checks for:

- **Silent skips** — rows, entries, or fields discarded without a durable record (present-but-unparseable data must be captured as a partial/raw/status record, not dropped; log the diagnostic at `Debug`)
- **Missing / incomplete fields** — artifact fields absent from the `Data` map; cherry-picked field lists instead of dynamic capture of everything
- **Incorrect parsing** — values misread, truncated, or mistyped (timestamps, binary blobs, enums)
- **Hardcoded assumptions** — column names, paths, or schema structure that could break across macOS versions
- **Timestamp accuracy** — `event_time` set to the most forensically meaningful time, with a precise `event_time_desc`
- **Read-only safety** — the source artifact is never modified or opened without read-only mode

Follow the [`/kangal-review` resolution policy](https://github.com/DataDog/kangal/blob/main/ai-runbooks/commands/kangal-review.md#resolution-policy);
the gate must pass before marking the module ready. Fix findings through
`/kangal-implement-fix`.
Evidence limitations must still be surfaced as durable records, logged at
`Debug` where applicable, and noted in the module's docs page.

The workflow reports one readiness state:

- `blocked` when a specification question or known validation failure remains
  unresolved. Failed validation is blocked whether the check failed or could
  not execute;
- `review-ready` when executable validation and `/kangal-review` pass but
  unavailable or unrepresentative evidence prevents a complete live comparison
  or parsing-completeness conclusion;
- `merge-candidate` when data-bearing live validation, independent comparison,
  parsing-completeness checks, required validation, and review all pass.

`merge-candidate` still requires normal human review and repository approval.

!!! tip "Stay forensically factual"
    Parse what the artifact actually contains — don't infer, guess, or omit fields. If something is unclear, flag it in the docs with a "Further research needed" chip rather than silently skipping it.

### Using the AI skills

This repo ships AI skills that encode all implementation rules and project
conventions. They live in `ai-runbooks/` (the single source of truth) and are
symlinked into `.claude/` (Claude Code) and `.cursor/` (Cursor); `AGENTS.md` at
the repo root exposes them to other agentic tools such as OpenAI Codex and
GitHub Copilot.

`/kangal-build-module` is the recommended entrypoint. The underlying skills
remain available for contributors who need to run or repeat one stage manually:

| Skill | What it does |
|---|---|
| `kangal-implement-module` | Scaffolds the module: interface, parsing, streaming, registration |
| `kangal-test-module` | Writes unit tests with fixture seams |
| `kangal-live-test-module` | Runs the module against real system artifacts and validates output |
| `kangal-document-module` | Generates the module docs page |
| `kangal-implement-fix` | Fixes review findings: triage with root cause, minimal fix, failing-first test, local check, fix review |

For a manual skill-by-skill run, use the following prompt:

```
I want to add a new Kangal module for [ARTIFACT NAME].

- Data source type: [SQLite / Plist / JSON / Directory / Log]
- Default path(s): [e.g. ~/Library/Safari/Cookies.db]
- Category: [activity / apps / browser / cloud / communication / edr / execution / filesystem / identity / logs / network / packages / system]
  Subcategories also exist where applicable (e.g. `apps/ide`, `browser/chrome`, `browser/safari`).
- Module name: [snake_case, e.g. safari_cookies]

Research notes:
[Paste relevant forensic research, field descriptions, or source references here.]

Use /kangal-implement-module to implement it, /kangal-test-module to write tests,
/kangal-live-test-module to validate against real artifacts, /kangal-document-module
to generate the docs page, and /kangal-review before opening the PR and as the
final review gate. `/kangal-review` runs Go quality, Kangal forensic checks,
recurring Kangal pitfalls, MkDocs build validation, link validation, and
docs/code consistency plus analyst readability checks. Fix its findings with
/kangal-implement-fix.
```

## Documentation

Every module ships with a docs page. Mirror the module source path under
`internal/modules/` into `docs/`, replacing `.go` with `.md`. For example,
`internal/modules/browser/safari/history.go` maps to
`docs/browser/safari/history.md`, and `internal/modules/system/emond.go` maps to
`docs/system/emond.md`. Use the source path, not the module `Name()` value such
as `safari_history`.

For AI agents, the
[writing standards](https://github.com/DataDog/kangal/blob/main/ai-runbooks/references/kangal-writing-standards.md)
are required. For human authors, ASD-STE100 is a recommendation.
See the [author scope](https://github.com/DataDog/kangal/blob/main/ai-runbooks/references/kangal-writing-standards.md#author-scope)
for the language review requirements.

When writing docs:

- Write for the incident responder first. The opening section should explain
  what evidence the module collects, where it comes from, what it can prove or
  suggest, and the main caveats.
- Document every emitted field and its source artifact. Explain how important
  fields should be interpreted or used as pivots.
- Cite forensic research, vendor docs, source code, man pages, standards, or
  schema references. Obey the
  [docs citation contract](https://github.com/DataDog/kangal/blob/main/ai-runbooks/review-components/kangal-review-docs/README.md#docscode-consistency).
- Distinguish durable artifact evidence from Kangal-derived convenience fields,
  summaries, and fallback values.
- Explain status, error, malformed, partial, and linked child record shapes when
  the module emits them.
- Flag unknowns — it's better to be transparent than wrong.

### Maturity tags

Add a frontmatter tag to indicate module maturity:

| Tag | Meaning |
|---|---|
| `alpha: true` | New, not yet tested against raw forensic output |
| `beta: true` | Parsing tested, docs need accuracy review |
| `new: true` | Code and docs up to date, not yet tested at scale |

For the normal AI-assisted module flow, a new module that has passed live
testing and has live-output-backed docs should usually use `new: true`, not
`alpha: true`.

Remove the tag once the module is stable and tested at scale.

### Preview docs locally

```bash
pip install -r requirements-docs.txt  # first time only
mkdocs serve
```

This starts a local server at `http://127.0.0.1:8000` with live reload.
