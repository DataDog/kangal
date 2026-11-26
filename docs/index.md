# [Kangal](#how-to-pronounce) — macOS Forensics

[Kangal](#how-to-pronounce) is a modular macOS forensics tool for incident response and threat hunting. It collects and processes evidence directly on the target host. It uses collection modules and emits JSONL to files or a local TCP endpoint.

It is delivered as a single, statically compiled binary for macOS on both Intel and Apple Silicon, designed to run via MDM or EDR tooling with no dependencies on the target host.

## Why the name?

> At Datadog, we like to name things after dog breeds. [Kangal](#how-to-pronounce) takes its name from the [Kangal shepherd dog](https://www.fci.be/nomenclature/Standards/331g02-en.pdf) of Türkiye.
>
> For me, the name also has a connection to home, Türkiye. My grandfather was a farmer, and our family had Kangals too. I grew up with stories of these large dogs that protected flocks of sheep from wolves. Their spiked collars helped protect them.
>
> Other stories showed their gentle side. You might meet one on a city street or wake up beside one while camping in the wild. There was your guardian, asleep beside you and eager for a stroke when you woke.
>
> Kangal, our macOS forensics collector, is our shepherd dog for the macOS flock. It collects evidence to help us protect the Macs in our care.
>
> — Mert Surmeli

## How to pronounce

Say **“kahn-GAHL”**, with stress on the second syllable and a hard **g**, as in “go”. This approximates the [Turkish pronunciation](https://en.wiktionary.org/wiki/Kangal#Turkish).

## Why Kangal

Existing open-source macOS forensic tools have consistent failure modes that reduce the quality and completeness of incident investigations:

- **Incomplete parsing.** Tools extract only the fields their developers considered important, rather than the full artifact. Disabled or non-default entries are silently skipped. This produces evidence gaps and missed indicators of compromise.
- **Hardcoded assumptions.** Parsers assume fixed artifact schemas that break across macOS versions, leading to silent failures and partial output.
- **No third-party coverage.** Common attack paths through developer tooling — npm packages, IDE extensions, package managers — are not addressed by general-purpose triage tools.
- **Opaque timestamps.** Tools emit timestamps without documenting their origin, leaving analysts to guess whether a time came from a database field, file metadata, or something else.
- **No structured output.** Output is not designed for ingestion into SIEMs or pipelines, creating friction for large-scale threat hunts and compromise assessments.

Kangal is designed to address each of these gaps directly.

## Principles

These principles inform every module and design decision in Kangal.

**Parse completely, not selectively.**
Every field in an artifact is collected. For SQLite databases, columns are discovered dynamically via `PRAGMA table_info` rather than hardcoded. For plists and JSON, the full structure is decoded. Disabled, hidden, and non-default entries are included. Selective extraction is a failure mode — it produces incomplete evidence and missed indicators of compromise.

**Never modify source artifacts.**
All access is read-only. Locked databases are safely copied to a temp location before parsing. The original artifact is never touched.

**Be transparent about timestamps.**
Every record carries an `event_time_desc` field that documents exactly which source field the timestamp was derived from (e.g., `"download finished time"`, `"artifact file mtime"`). Analysts should never have to guess what a timestamp means.

**Collect evidence, don't interpret it.**
Modules are scoped to parsing and collection only. Kangal does not infer intent, assign event names, or make analytical conclusions. It is a forensic data provider, not a detection engine — that judgement belongs to the analyst.

**Parse defensively.**
Parsers dynamically inspect artifact structure and tolerate schema changes, OS version differences, and partial or malformed data. Hardcoded assumptions about artifact layouts break across macOS versions and should be avoided.

**Fail loudly, continue collecting.**
Errors in individual modules are logged verbosely with structured fields at every decision point. A failure in one module does not halt collection of others.

## Key capabilities

- Modular collection via a registry of modules
- Fast triage of a sensible default set
- Targeted collection per module or category (e.g., `browser`)
- Gzip-compressed JSONL records to a timestamped directory or single file, with optional plain JSONL file output and plain JSONL TCP streaming
- Designed for macOS; modules can be guarded with `//go:build darwin`

## Out of scope

Kangal is scoped to artifact collection and parsing. The following are explicitly out of scope:

- Bit-for-bit disk imaging or memory capture
- Endpoint distribution and execution (handled by MDM/EDR)
- SIEM integration, we use Datadog Agent for this.
- Event interpretation — Kangal does not assign event names or make analytical conclusions

## Start here

- [Quick start](guide/quick-start.md): collect evidence with Kangal.
- [Modules and groups](guide/modules-and-groups.md): select the modules to run.
- [Output](guide/output.md): choose where Kangal writes records.
- [Record schema](output/record-schema.md): read the records.
- [Status record](output/status-record.md): find if a module collected all evidence.
- [Contributing](CONTRIBUTING.md): build, test, and add new modules.
- [Architecture](ARCHITECTURE.md): planning, bounded runtime streaming,
  verified file enrichment and concurrency.

Browse available modules from the left sidebar.

Third-party software and fonts: [licenses and notices](THIRD_PARTY_LICENSES.txt).
