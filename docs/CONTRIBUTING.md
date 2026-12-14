# Contributing

Thank you for contributing to Kangal. This page tells you which path to use for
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

If the module needs changes outside its own package, open an issue first.
Examples are changes to collection orchestration, shared resources or the
record schema, or a new dependency. These are architecture changes.

### New features, architecture changes, and large changes

Open a
[feature or change request](https://github.com/DataDog/kangal/issues/new?template=feature_request.md)
first. Describe the problem, the goals, and the non-goals. Wait for a
maintainer to agree on the approach before you write the code. This step
prevents work that the maintainers cannot merge.

### Bugs

Open a
[bug report](https://github.com/DataDog/kangal/issues/new?template=bug_report.md).
Include the Kangal version, the macOS version, the exact command, and the `-v`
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

To investigate CPU, allocation, blocking, mutex-contention, or scheduler costs
in the real collection path, build the developer-only profiling binary:

```bash
make build-profile # produces ./kangal-profile
```

The profiling binary has the same optimization as the normal binary, and it
adds file-based profiling flags. Set exactly one flag for each run:

```bash
./kangal-profile collect \
  -m chrome_history \
  -o /dev/null \
  --no-compression \
  --cpuprofile /tmp/kangal-cpu.pprof
```

The available flags are `--cpuprofile`, `--memprofile`, `--blockprofile`,
`--mutexprofile`, and `--trace`. `--memprofile` records cumulative allocations.
The blocking profiler samples approximately one event for each 100
microseconds of blocked time. The mutex profiler samples one in ten contention
events.

A profile path must not already exist. The profiling binary creates profile
files with owner-only permissions. A profile path and `collect --out` must
identify different files.

To profile `collect` with file output, give an explicit `--out`. When you need
only the profile, use `/dev/null`. To exclude gzip work from the profile, add
`--no-compression`. To profile the production output path, do not add it. TCP
output does not require `--out`.

To symbolize pprof data, use the exact profiling binary:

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

Run each profile type in a separate invocation, so that their overheads do not
distort one another. For elapsed-time baselines, use the normal `kangal`
binary without profiling.

Most modules read protected system databases. For full output, run as root:

```bash
sudo ./kangal show chrome_history -v
```

## Testing Your Output

Preview results in the terminal with `show`:

```bash
./kangal show chrome_history
```

To see the debug and verbose log messages without the JSON output, redirect stdout to `/dev/null`. The terminal then shows only stderr, with the debug messages:

```bash
./kangal show chrome_history -v 1>/dev/null
```

To test TCP output, configure a local JSONL receiver on a port that you select.
This example uses port `9000`:

```bash
./kangal collect -m chrome_history -t 9000 -v
```

The receiver gets the module records, the manifests and the `kangal_debug`
records. `-v` also prints the log lines on stderr.

!!! note "Local receiver"
    Start the receiver before this command. Use a receiver that you control,
    because collection records can contain personal and sensitive data.

Always compare your output with the output of other forensic tools. Your module should produce **equal or more** events, because other collectors sometimes filter records. If your module produces fewer events, it possibly misses data.

## Writing a New Module

We recommend an agentic AI tool, for example Claude Code or Cursor, to scaffold and build forensic collectors. Such a tool handles boilerplate well and makes iteration faster. But **do the research first**.

We recommend that you start the guided build workflow:

```text
/kangal-build-module <ticket, URL, pasted context, or direct module request>
```

`/kangal-build-module` does these steps:

1. It clarifies the request until it identifies one bounded artifact.
2. It does source and local-host research.
3. It interviews you through the forensic decisions that are necessary to
   approve a module specification.
4. It follows the existing implementation, test, live-test, and documentation
   skills.
5. It runs `/kangal-review`, assigns a readiness classification, and presents
   an unstaged local diff.

By default, it does not commit, push, or open a PR.

The final `/kangal-review` gate reviews code and docs together. It checks
forensic soundness, Go quality, documentation accuracy/readability, and
Kangal-specific items such as privileged-read/symlink safety and
registry/schema conformance. The forensic review checks for:

- Silent skips: rows, entries, or fields that the module discards without a durable record. Capture present-but-unparseable data as a partial, raw, or status record. Do not drop it. Log the diagnostic at `Debug`.
- Missing or incomplete fields: artifact fields that are absent from the `Data` map. Cherry-picked field lists instead of dynamic capture of all fields.
- Incorrect parsing: values that the module misreads, truncates, or gives the wrong type (timestamps, binary blobs, enums).
- Hardcoded assumptions: column names, paths, or schema structure that could break across macOS versions.
- Timestamp accuracy: `event_time` is the most forensically meaningful time, with a precise `event_time_desc`.
- Read-only safety: the module never modifies the source artifact and never opens it without read-only mode.

Follow the [`/kangal-review` resolution policy](https://github.com/DataDog/kangal/blob/main/ai-runbooks/commands/kangal-review.md#resolution-policy).
The gate must pass before you mark the module ready. Fix findings with
`/kangal-implement-fix`. Still record evidence limitations as durable records,
log them at `Debug` where applicable, and note them in the docs page of the
module.

The workflow reports one readiness state:

- `blocked` when a specification question or known validation failure is not
  resolved. Failed validation is `blocked` when the check failed and also when
  it could not run.
- `review-ready` when executable validation and `/kangal-review` pass, but
  unavailable or unrepresentative evidence prevents a complete live comparison
  or parsing-completeness conclusion.
- `merge-candidate` when data-bearing live validation, independent comparison,
  parsing-completeness checks, required validation, and review all pass.

`merge-candidate` still requires normal human review and repository approval.

!!! tip "Stay forensically factual"
    Parse what the artifact contains. Do not infer, guess, or omit fields. If something is unclear, flag it in the docs with a "Further research needed" chip. Do not skip it silently.

### Using the AI skills

This repo ships AI skills that encode all implementation rules and project
conventions. The skills are in `ai-runbooks/`, the single source of truth.
Symlinks make them available in `.claude/` (Claude Code) and `.cursor/`
(Cursor). `AGENTS.md` at the repo root exposes them to other agentic tools,
such as OpenAI Codex and GitHub Copilot.

`/kangal-build-module` is the recommended entrypoint. The underlying skills
stay available for contributors who must run or repeat one stage manually:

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

Every module has a docs page. Mirror the module source path under
`internal/modules/` into `docs/`, and replace `.go` with `.md`. For example,
`internal/modules/browser/safari/history.go` maps to
`docs/browser/safari/history.md`, and `internal/modules/system/emond.go` maps to
`docs/system/emond.md`. Use the source path. Do not use the module `Name()`
value, such as `safari_history`.

For AI agents, the
[writing standards](https://github.com/DataDog/kangal/blob/main/ai-runbooks/references/kangal-writing-standards.md)
are required. For human authors, ASD-STE100 is a recommendation.
See the [author scope](https://github.com/DataDog/kangal/blob/main/ai-runbooks/references/kangal-writing-standards.md#author-scope)
for the language review requirements.

When you write docs:

- Write for the incident responder first. In the opening section, explain
  what evidence the module collects, where it comes from, what it can prove or
  suggest, and the main caveats.
- Document every emitted field and its source artifact. Explain how to
  interpret the important fields or use them as pivots.
- Cite forensic research, vendor docs, source code, man pages, standards, or
  schema references. Obey the
  [docs citation contract](https://github.com/DataDog/kangal/blob/main/ai-runbooks/review-components/kangal-review-docs/README.md#docscode-consistency).
- Distinguish durable artifact evidence from Kangal-derived convenience fields,
  summaries, and fallback values.
- Explain status, error, malformed, partial, and linked child record shapes when
  the module emits them.
- Flag unknowns. It is better to be transparent than wrong.

### Maturity tags

Add a frontmatter tag to show the maturity of the module:

| Tag | Meaning |
|---|---|
| `alpha: true` | New, not yet tested against raw forensic output |
| `beta: true` | Parsing tested, docs need accuracy review |
| `new: true` | Code and docs up to date, not yet tested at scale |

In the normal AI-assisted module flow, a new module that passed live testing
and has docs from live output should usually use `new: true`. It should not use
`alpha: true`.

When the module is stable and tested at scale, remove the tag.

### Preview docs locally

```bash
pip install -r requirements-docs.txt  # first time only
mkdocs serve
```

This command starts a local server at `http://127.0.0.1:8000` with live reload.
