# [Kangal](#how-to-pronounce) — macOS Forensics

[Kangal](#how-to-pronounce) is a modular macOS forensics tool for incident response and threat hunting. Its collection modules collect and process evidence directly on the target host. Kangal writes JSON Lines (JSONL) records to files or to a local TCP endpoint.

Kangal is one self-contained binary for macOS on Intel and Apple Silicon. Mobile device management (MDM) and endpoint detection and response (EDR) tools can run it. You do not install anything on the target host.

## Why the name?

> At Datadog, we like to name things after dog breeds. [Kangal](#how-to-pronounce) takes its name from the [Kangal shepherd dog](https://en.wikipedia.org/wiki/Kangal_Shepherd_Dog) of Türkiye.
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

We needed a collector that fits the way a large organisation responds to incidents. It had to do three things:

- Start remotely and reliably, on one host or on thousands.
- Send the results back reliably, at any size, through the log agent that is already on the host.
- Give every analyst data that is ready to search, so that analysts do not parse raw artifacts manually.

These needs led to one design decision: Kangal parses the evidence and adds context, such as code-signing details, on the host where it finds the evidence. It sends structured records to the log agent on the same host, for example the Datadog Agent. Every analyst can then search the data as soon as possible.

## Principles

These principles apply to every module and design decision in Kangal.

**Parse completely, not selectively.**
Kangal collects every field of an artifact. For SQLite databases, it reads the columns from the live schema at run time. For plists and JSON, it decodes the full structure. It includes disabled, hidden and non-default entries. Selective extraction gives incomplete evidence and can hide indicators of compromise.

**Never modify source artifacts.**
All access is read-only. Before Kangal parses a locked database, it copies the database to a temporary location. Kangal never changes the original artifact.

**Be transparent about the data.**
Each module page gives the source, the meaning and the format of each field. The `event_time_desc` field of each record identifies the source field of the timestamp, for example `"download finished time"` or `"artifact file mtime"`. Analysts do not have to guess what a value means.

**Collect evidence, do not interpret it.**
Modules parse and collect only. Kangal does not infer intent, assign event names or make analytical conclusions. Kangal is a forensic data provider. It is not a detection engine. The analyst makes the judgement. Context such as code-signing details describes the evidence and does not interpret it.

**Parse defensively.**
Parsers inspect the structure of each artifact at run time. Schema changes, macOS version differences and malformed data do not stop collection. Parsers do not depend on fixed artifact layouts, because these layouts change between macOS versions.

**Fail loudly, continue collecting.**
Each module ends with a [`collection_status`](output/status-record.md) record. This record tells whether the module completed, which sources failed and why, and whether evidence is missing. A failure in one module does not stop the other modules.

## Key capabilities

- Groups for common tasks: `triage`, `live`, `forensic/persistence` (`-m persistence`), `forensic/peripherals` (`-m peripherals`) and `all`. See [Modules and groups](guide/modules-and-groups.md).
- Collection of selected modules, categories or subcategories, for example `-m browser` or `-m live,browser`.
- Output to a `.tar` archive (the default), to one file (`--out`), to a local TCP endpoint (`--tcp`) or to S3 (`--s3-upload`). `--split-size` splits the archive into parts. See [Output](guide/output.md).
- A live [progress display](guide/output.md#progress-display) (`--progress`).
- One [`collection_status`](output/status-record.md) record for each module.
- [Code-signing details](output/coverage.md#code-signing-notarization-and-bundle-enrichment) for many persistence items: the signer and the Team ID. Some modules, for example `pam_modules`, also check for an Apple anchor.
- Coverage of developer tools and AI agents: [npm packages](packages/npm.md), [IDE automation](apps/ide/ide_automation.md), and [Claude Code](ai/claude/transcripts.md) and [Codex](ai/codex/transcripts.md) transcripts.

## Out of scope

Kangal collects and parses artifacts. These items are out of scope:

- Bit-for-bit disk imaging or memory capture
- Endpoint distribution and execution. MDM or EDR tools do this.
- Security information and event management (SIEM) integration. Kangal sends records to a log agent, such as the Datadog Agent.
- Event interpretation. Kangal does not assign event names or make analytical conclusions.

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
