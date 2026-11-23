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

## Record schema

Module records use this schema. Kangal does not include `source_path` when a record has no source path. Kangal always includes all other schema fields.

| Field | Description |
|---|---|
| `module` | Name of the module that produced the record (e.g. `safari_history`) |
| `category` | Top-level module category: the first directory under `internal/modules/`. Currently one of: `activity`, `ai`, `apps`, `browser`, `cloud`, `communication`, `edr`, `execution`, `filesystem`, `identity`, `logs`, `network`, `packages`, `system`. A category can have subcategories, such as `apps/ide`, `browser/chrome` and `browser/safari`. This field always has the top-level value, for example `browser` for a `browser/chrome` module. You can use a category and a subcategory with `-m`. |
| `collection_id` | ID for the collection run, shared across all records in a single execution. Kangal generates a UUID v4 by default, or uses the exact value supplied with `--collection-id`. |
| `hostname` | Hostname of the machine where collection ran |
| `username` | User account the artifact belongs to |
| `collected` | UTC timestamp of when the record was collected |
| `event_time` | The most forensically accurate timestamp for the artifact event |
| `event_time_desc` | Documents exactly which source field `event_time` was derived from (e.g. `"download finished time"`, `"artifact file mtime"`) |
| `source_path` | Path of the source artifact. Kangal does not include this field when a record has no source path. |
| `tool` | Always `kangal`. Distinguishes Kangal records from other tools in the same pipeline. |
| `tool_version` | Git hash derived version of the binary used |
| `data` | All parsed artifact fields in a verbose, lossless representation |

The `event_time_desc` field is a first-class part of the schema — analysts should never have to guess what a timestamp means or trace it back to source code.

## Out of scope

Kangal is scoped to artifact collection and parsing. The following are explicitly out of scope:

- Bit-for-bit disk imaging or memory capture
- Endpoint distribution and execution (handled by MDM/EDR)
- SIEM integration, we use Datadog Agent for this.
- Event interpretation — Kangal does not assign event names or make analytical conclusions

## Quick start

- Collect browser artifacts into one archive file:

```bash
kangal collect -m browser
# Creates: 20251113-143022-host1-kangal.tar
# Contains: 20251113-143022-host1-kangal/browser/*.json.gz
```

- Collect specific modules and keep the directory instead of the archive:

```bash
kangal collect -m safari_history,safari_downloads --no-archive
# Creates: 20251113-143022-host1-kangal/browser/safari-history.json.gz
#          20251113-143022-host1-kangal/browser/safari-downloads.json.gz
```

- Divide the archive into parts of 500 MiB for upload:

```bash
kangal collect -m all --split-size 500M
# Creates: 20251113-143022-host1-kangal.tar.001, 20251113-143022-host1-kangal.tar.002, ...
```

- Upload the archive to a presigned S3 PUT URL, then delete the local file:

```bash
export KANGAL_S3_PUT_URL="$PUT_URL"
sudo -E kangal collect -m all --s3-upload
```

- Upload one gzip-compressed JSONL file that a log pipeline can ingest:

```bash
export KANGAL_S3_PUT_URL="$PUT_URL"
sudo -E kangal collect -m all --out records.json.gz --s3-upload
```

!!! warning "Use `sudo -E` for S3 uploads"
    Kangal reads the upload URL only from `KANGAL_S3_PUT_URL`. `sudo` removes
    environment variables, so `sudo kangal ... --s3-upload` without `-E`
    stops with an error before the collection starts. Do not put the URL on
    the `sudo` command line (`sudo KANGAL_S3_PUT_URL=... kangal`), because
    process listings and EDR record command lines.

- Collect to one gzip-compressed file:

```bash
kangal collect -m safari_history --out output.json.gz
```

File output is gzip-compressed by default. Use a `.json.gz` extension so other
tools can identify the content. Use `--no-compression` for plain JSONL:

```bash
kangal collect -m safari_history --no-compression --out output.json
```

- Stream results as JSONL over TCP (for ingestion/testing):

```bash
kangal collect -m npm_packages --tcp 9000
```

- Show results as pretty JSON in terminal:

```bash
kangal show npm_packages
```

- Collect all modules in a group:

```bash
kangal collect -m system
```

- Correlate a collection with an external case or orchestration run:

```bash
kangal collect -m browser --collection-id incident-2026-08-06
```

`--collection-id` accepts any non-empty string and preserves it verbatim in
records and logs. If the flag is omitted or empty, Kangal generates a UUID v4.
Callers that set the value are responsible for its uniqueness.

`collect` runs up to 8 module `Stream` calls concurrently by default. Use
`--concurrency N` to choose another positive limit, or `--concurrency 0` for an
unlimited module count. Consumers of a shared live filesystem or Unified Log
provider are admitted as a complete cohort. Each module uses one ordinary slot,
while pending modules use none. If a positive limit is smaller than the selected
cohort, planning fails before collection starts. Each selected live source has
one named orchestrator-owned coordinator, and those coordinators do not consume
module slots. The filesystem coordinator owns four directory readers; it joins
them before returning. Each reader has a 64 KiB bulk buffer, and a shared cache
retains up to 16 parent directory descriptors. One module can declare the filesystem or Unified Log as its blocking live
source, but not both. Different modules in one collection can use the two
sources, which remain separate cohorts. Lazy SHA-1, code-signing, notarization,
and bundle services can coexist with the module's live source and do not create
another cohort.

See [planning and validation](ARCHITECTURE.md#planning-and-validation), then
use the separate execution views for
[module scheduling](ARCHITECTURE.md#runtime-scheduling-and-concurrency),
[shared-resource data flow](ARCHITECTURE.md#shared-resource-data-flow),
the concrete
[shared Darwin filesystem flow](ARCHITECTURE.md#shared-darwin-filesystem-walker),
the concrete
[shared Unified Log flow](ARCHITECTURE.md#shared-unified-log-provider),
the focused
[file identity and SHA-1 enrichment flow](ARCHITECTURE.md#file-identity-and-sha-1-enrichment),
the separate
[lazy artifact enrichment flows](ARCHITECTURE.md#code-signing-notarization-and-bundle-enrichment),
and
[`collect` record output](ARCHITECTURE.md#record-output-during-execution).

```bash
kangal collect -m all --concurrency 4
```

!!! warning "The `all` group includes the filesystem timeline"
    `filesystem_timeline` scans the live startup-disk namespace and emits one
    metadata record per observed path. A host can produce millions of records
    and tens of GB of output. Use an output target with enough free
    space, and use root plus Full Disk Access when complete coverage matters.

## Groups and categories

Use `-m` with a group, a category or a module name. Separate the names with
commas, for example `-m live,browser`.

A group is a named set of modules for an investigation task:

| Group | Modules |
|---|---|
| `live` | Live system state, in this order: `process`, `network_connections`, `neighbor_cache`, `utmpx`, `connected_devices`. |
| `triage` | A first response. The group lists its modules in this order: first the `live` modules, then the `forensic/persistence` modules except `git_hooks` and `ide_automation`, then `chrome_cookies`, `chrome_downloads`, `chrome_history`, `keychain_items`, `safari_downloads`, `safari_history` and `shell_history`. This list order does not set the start order. The scheduler sets the start order, so a live module can start after other modules. |
| `forensic/persistence` | Items that start code or content again without a new user action: at startup, at login, on a schedule, when an app starts, or through browser push. This group includes `git_hooks` and `ide_automation`. |
| `forensic/peripherals` | Attached devices, wireless devices, devices on the local network and open network connections: `connected_devices`, `wireless_devices`, `neighbor_cache` and `network_connections`. |
| `all` | All modules. This group includes the large-output modules. |

A category is the set of modules from one top-level source directory, for
example `browser` or `system`. A category can have subcategories, such as
`browser/chrome`. A subcategory is the set of modules from one subdirectory.
`kangal list` shows each subcategory under its category. You can use a
category and a subcategory with `-m`. The record field `category` always has
the top-level value, for example `browser` for a `browser/chrome` module.

### Short names

For a group or a category with a `/` in its name, you can also use the last
part of the name. For example, `-m chrome` is the same as
`-m browser/chrome`, and `-m persistence` is the same as
`-m forensic/persistence`. Kangal makes the short names from the group and
category names, so a new subcategory gets a short name automatically.

- A full module name or a full group name always has priority over a short
  name.
- When two or more groups have the same last part, the short name is
  ambiguous. `kangal collect` and `kangal list` then stop with an error that
  names each full name. Use the full name.

`kangal list` shows the short name after the full name, for example
`browser/chrome  (-m chrome)`.

### List the groups and modules

`kangal list` shows an overview:

- **Groups**: each group, with its number of modules and its purpose. A
  group with a short name shows it before the purpose, for example
  `(-m persistence)`.
- **Categories**: each category, with the `-m` value and its modules. Each
  module has a one-line summary. The `-m` value is the short name when the
  category has one.

`kangal list <name>` shows the details of one name:

- For a group or a category: its purpose, and its modules with their
  summaries. A group other than `all` shows its modules in the group
  order. `all` and the categories show them in name order.
- For a module: its categories, its groups and its full description.

```bash
kangal list
kangal list triage
kangal list chrome
kangal list fsevents
```

An unknown name gives an error, and Kangal exits with status 1.

The output fits the terminal width. When stdout is not a terminal, the width
is 80 columns. Kangal wraps long summaries. It does not cut a module name.

### Colour

When stdout is a terminal, `kangal list` and the help (`--help`) use colour.
Section titles are bold and tan. Group, category, command and flag names are
bold. Module names and summaries use the normal text colour. Kangal uses no colour in these conditions:

- The `NO_COLOR` environment variable has a value.
- `TERM` is `dumb`.
- stdout is not a terminal, for example a pipe or a file.

The text is the same with and without colour.

### Large-output modules

`kangal list` shows `!!!` after the group `all` and after each large-output
module. With colour, the marker is bold and red. In one live run, `fsevents` wrote 113 million records,
`unifiedlogs` wrote 37 million records and `filesystem_timeline` wrote 11
million records. The next largest module wrote 0.13 million records.

!!! warning "Large output"
    `fsevents`, `unifiedlogs` and `filesystem_timeline` can write tens of GB.
    Keep compression on (do not use `--no-compression`) or send the output
    with `--tcp`.

`kangal list` shows this warning at the end. The warning starts with the same
`!!!` marker. `kangal list all`, `kangal list`
with one of these modules, and `kangal list` with a group or category that
contains one of these modules also show it.

## Output destinations

Records are always line-delimited JSON (JSONL) before transport encoding. File
output is gzip-compressed by default. The destination is chosen by these flags:

- neither destination flag: gzip-compressed `.json.gz` files in a timestamped directory organized by module category, packed into one uncompressed `<timestamp>-<host>-kangal.tar` file at the end of the run (default)
- `--out <path>`: one gzip-compressed JSONL file
- `--no-compression`: plain `.json` files in default mode, or plain JSONL with `--out`
- `--no-archive`: keep the timestamped directory instead of the `.tar` file
- `--split-size <size>`: divide the `.tar` file into parts of this size, e.g. `500M` or `2G` (default mode only)
- `--s3-upload`: upload the `.tar` file, or the `--out` file, to the presigned S3 PUT URL in `KANGAL_S3_PUT_URL`, then delete the local file (not with `--tcp`, `--no-archive` or `--split-size`; at most 5 GiB). Kangal takes the URL only from the environment, so it is not in the process list. ⚠️ Use `sudo -E`.
- `--keep-local`: keep the local file after the upload
- `--tcp <port>`: plain JSONL over a single TCP connection to localhost (no TLS yet)

`--tcp` takes precedence over `--out`. Compression options do not affect TCP.
With `--tcp`, Kangal connects before the run and stops if no receiver
listens. If the receiver stops reading for 30 seconds, Kangal stops sending.
It reports how many records it did not write, and exits with status 1.
To extract split parts, run `cat <timestamp>-<host>-kangal.tar.* | tar -x`.

Kangal deletes the local file only when S3 confirms it stored the same bytes.

A run that succeeds prints nothing. With `-v`, Kangal logs one Debug line
for each output file or directory when the run ends. For an uploaded file,
this line gives the SHA-1 and the upload result. With `--tcp`, or with
`--out` and no `--s3-upload`, Kangal logs no such line. Kangal logs these
lines after it closes the output, so the debug log does not contain them.

| Result | Debug line |
|---|---|
| Archive | `output: <timestamp>-<host>-kangal.tar` |
| Split archive | One line for each part: `output: <timestamp>-<host>-kangal.tar.001`, `output: <timestamp>-<host>-kangal.tar.002`, and so on |
| Directory (`--no-archive`, or Kangal kept it after an error) | `output: <timestamp>-<host>-kangal` |
| Failed or skipped upload (Kangal also prints the error) | `output: <file>` |
| S3 confirmed the bytes | `uploaded: <file> (sha1 <sha1>, verified; local file deleted)` |
| S3 confirmed the bytes, with `--keep-local` | `uploaded: <file> (sha1 <sha1>, verified; local file kept)` |
| S3 confirmed the bytes, but Kangal could not delete the file (Kangal also prints the error) | `uploaded: <file> (sha1 <sha1>, verified; local file not deleted: <reason>)` |
| S3 accepted the file but sent no checksum | `upload not verified; local file kept: <file> (sha1 <sha1>; S3 returned no CRC-64/NVME checksum)` |
| S3 accepted the file but sent a different checksum | `upload not verified; local file kept: <file> (sha1 <sha1>; S3 returned CRC-64/NVME "<remote>", Kangal computed <local>)` |

An upload that S3 accepted but did not confirm does not change the exit code.
A failed upload or a failed delete makes Kangal exit with status 1.
Without `-v`, Kangal prints log lines only for errors. While the
`--progress` display runs, Kangal prints no log lines outside the display.
It keeps the error lines and prints them below the summary, under the
heading `Errors during collection:`.

When Kangal cannot write records, for example because the disk is full,
it prints the first failure for each module and error in full. At the end,
it prints one line for each module and error with the number of the other
failures: `write failed for <N> more records of <module>: <error>`. With
`-v`, each failure also shows at debug level. The `errors` list in the
final manifest has one entry for each module and error: the first error,
followed by `(and <N> more records of <module>)` when the same failure
occurred again.

### Checks before collection

Before it collects, Kangal stops for these problems. It prints the error,
exits with status 1, and writes no output.

- A name in `-m` is not a module or a group. The error gives each unknown
  name. To see the module and group names, run `kangal list`. See
  [Groups and categories](#groups-and-categories).
- An item in `-m` is empty, for example in `-m triage,` or `-m ''`. Give a
  module or group name, or remove the extra comma.
- `KANGAL_S3_PUT_URL` is set, but `--s3-upload` is not given. Add
  `--s3-upload`, or unset the variable.

### Progress display

`--progress` (`-p`) shows the run details and the live state of each
module on stderr. When the terminal can draw images, the header also shows
the Kangal logo. When the terminal cannot draw images and is wide enough, the
header shows the Kangal name in large text characters. When the terminal is
not wide enough, or its width is not known, the header shows only the run
details. The display works only when stderr is
a terminal. It does not change the records, stdout or the exit code.
`NO_COLOR` turns off the colour and the logo image. The text logo stays.

- Each row shows a symbol: `○` pending, `◐` running (the circle turns),
  `✓` done, `!` partial and `✗` failed. A module is partial when its
  `collection_status` record has `partial: true`. That record gives the
  reasons. See [Status record](ARCHITECTURE.md#status-record).
- A shared source row shows its live count of entries or lines. A module
  row shows the number of records that Kangal wrote for it.
- While the display runs, Kangal prints no log lines on stderr outside the
  display. Kangal keeps the lines at error level and above, and prints them
  below the summary, so they are not lost. The heading
  `Errors during collection:` comes above them. When there is no kept line,
  there is no heading. The debug log keeps the lines from before the
  output closes. With `-v`, the last log lines show in the display, above
  the bar, when the terminal is tall enough.
- At the end, a summary gives the counts, each partial or failed module,
  the number of modules that did not finish and the upload result. The
  error lines from the display time and a command error print below the
  summary.
- For each partial module, the summary lists the causes, with up to 3 paths
  for each cause and a fix hint. The display finds each cause from the
  error text in the status record. See
  [Status record](ARCHITECTURE.md#status-record).

| Cause | How Kangal finds it | Fix |
|---|---|---|
| Privacy | The error text has `operation not permitted`. | Give Full Disk Access to the app that starts Kangal (the terminal app, or the EDR agent). |
| Root | The error text has `permission denied`. | Run Kangal with `sudo`. When Kangal runs as root, the summary gives no fix. |
| Other | All other reasons. | Read the `collection_status` record. |

### Debug log

`collect` writes its log lines to its output, with or without `-v`. Lines
that Kangal logs while or after it closes the output are not in the debug
log. Each line becomes one record with module `kangal_debug` and category
`collection_meta`. The record `data` holds every field of the line. When
the message starts with `<name>: `, `data.log_source` holds that name: the
module, or the package of a helper that several modules share. To get the
lines of one module, filter on `data.log_source`, for example `cron_jobs`.

`event_time` is the time of the line, and `event_time_desc` is `log_time`.
A line without a time that Kangal can read gets the record's `collected`
time instead.
Its `event_time_desc` is `collection_time (log line has no parseable time field)`.
A line that is not valid JSON keeps its text in `data.raw` and the parser
error in `data.parse_error`.

- Default mode: the file `collection_meta/kangal-debug.json.gz` in the
  timestamped directory (`kangal-debug.json` with `--no-compression`). It is
  in the `.tar` file or its parts, and in the upload with `--s3-upload`. With
  `--no-archive`, it stays in the directory.
- `--out`: the same file as the other records.
- `--tcp`: the same connection as the other records.

`-v` also prints each line on stderr as readable text. If Kangal cannot write
a debug log record, it stops the debug log. At the end of the run, it reports
the error and the minimum number of lines that it got and did not write.
Lines from earlier writes that were still in a buffer can also be lost, and
the last record before the error can be incomplete. Kangal then exits with status 1.

Kangal code must not log artifact content. Log lines can still
contain the paths that Kangal opened, account names, command invocations and
error text. Some module log lines also contain values from artifacts, such as
symlink targets or key names.

Kangal keeps each collected JSON event at or below 920 KiB, including its newline.
See [large output records](ARCHITECTURE.md#large-output-records) for chunk fields and reassembly steps.

## Permissions

Some modules (for example Safari databases and TCC-protected locations)
need Full Disk Access. Give Full Disk Access to the app that starts Kangal
(the terminal app, or the EDR agent). `sudo` alone does not give Full Disk
Access. When macOS stops a read, the module writes the failure to its
`collection_status` record. See [Status record](ARCHITECTURE.md#status-record).

## Learn more

- [Contributing](CONTRIBUTING.md) — build, test, and add new modules
- [Architecture](ARCHITECTURE.md) — planning, bounded runtime streaming,
  verified file enrichment, concurrency, and output strategies

Browse available modules from the left sidebar.

Third-party software and fonts: [licenses and notices](THIRD_PARTY_LICENSES.txt).
