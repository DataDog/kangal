---
name: kangal-live-test-module
description: Run a kangal module live on the local macOS host and verify output. Use when the user asks to live test, run locally, or verify a module against real system data. This is step 3 in the module development flow after kangal-test-module.
---

# Live Test a Kangal Module

## Prerequisites

- Unit tests pass (kangal-test-module skill completed)
- Running on macOS (modules use `//go:build darwin`)
- The module is registered in `cmd/kangal/modules.go`

## Live-Test Notes

This skill writes `.kangal/live-test-notes.md` in the
[Live-Test Notes schema](../../references/kangal-build-module-research.md#live-test-notes).
It fills every line except "Example provenance" (`kangal-document-module`) and
"Synthetic documentation fallback"/"User decision" (`kangal-build-module`
Phase 3; in a standalone run, the skill that asks the user writes them, and
this skill writes "Synthetic documentation fallback: not needed" and "User
decision: none" when the run emitted data records).
Values are sanitized summaries only, per
[Data Handling](../../references/kangal-build-module-research.md#data-handling).

| Line | Filled in |
|---|---|
| Implementation identity, Binary digest | Step 1 |
| External session ID, Sanitized Kangal command, Privilege/FDA context | Step 2 |
| Data records observed, Status/error records observed | Step 3a |
| Emitted keys | Step 3d |
| Parsing completeness, Cross-check result | Step 5 |
| Evidence validity, Residual risk | Verification Checklist |

## Step 1: Build Kangal

```bash
make build
```

Record the binary's SHA-256, naming it `${KANGAL_BINARY}`, per
[Workflow-Built Kangal Binary](../../references/kangal-build-module-research.md#workflow-built-kangal-binary),
in the "Binary digest" line. Record "Implementation identity" as the
`kangal_snapshot` tree taken just before the build
(`. ai-runbooks/scripts/kangal-checks.sh; kangal_snapshot`), so untracked
module files are included.

Verify the module is listed:

```bash
./kangal list
```

Confirm the new module appears with correct name, category, and description.

## Step 2: Run the Module

### Single Module Collection

Kangal runs as root, and the app that starts Kangal (the terminal app, or
the EDR agent) has Full Disk Access. The validation run is root from a
terminal app that has Full Disk Access (`sudo` alone does not bypass TCC).

Every privileged run and every output path follows
[Live Evidence and Privileged Runs](../kangal-build-module/SKILL.md#live-evidence-and-privileged-runs):
write output only under the mode-`0700` session directory (or the transient
root-owned `<ROOT_DIR>` of the privileged run), outside the repository, and propose the command for the user to run. Do not run `sudo`
yourself. Privileged runs use only the binary from Step 1, installed into a
root-owned `<ROOT_DIR>`. The full sequence (create the directory, install,
digest check, run, copy out, remove) comes from
[Workflow-Built Kangal Binary](../../references/kangal-build-module-research.md#workflow-built-kangal-binary);
every run line below is its run step only. `${OUTPUT_DIR}` is the session
directory that receives the copied output.

```bash
/usr/bin/sudo -- '<ROOT_DIR>/kangal' collect -m <module_name> -v -o '<ROOT_DIR>/<module_name>.json.gz'
```

The `-v` flag enables verbose (debug) logging.

Only the root + Full Disk Access run is full live validation. When that run is
impossible, the non-root run is the partial run: it keeps its residual risk,
and its real records may be documented
([partial-run rule](../kangal-build-module/SKILL.md#live-evidence-and-privileged-runs)).
Otherwise a non-root run is an extra degradation check (Step 4).

Record the opaque session directory basename ("External session ID"), the run
line with placeholders ("Sanitized Kangal command"), and root, Full Disk
Access, and terminal context ("Privilege/FDA context").

### Shared-Source Consumers

A filesystem or Unified Log consumer must also satisfy the
[shared filesystem contract](../../references/kangal-collection-orchestration/filesystem.md#darwin-filesystem-streaming),
the [Unified Log contract](../../references/kangal-collection-orchestration/unified-log.md#unified-log-streaming),
[live-source execution](../../references/kangal-collection-orchestration/live-sources.md#live-source-execution),
and pitfalls A5 (Unified Log) and A6 (filesystem) in the
[collection contracts](../../references/kangal-common-pitfalls.md#a-kangal-collection-contracts).
Live-test what those contracts require from records: one named source worker,
no module-owned walk or second `/usr/bin/log` command, records that arrive
while the source runs, the complete `data.filesystem_observation` on each
candidate record, and the terminal status counters. Then cancel one run and
confirm that no source worker, module permit, or blocked queue remains.

Compare one regular-file observation with `/usr/bin/stat -f`. Before you
compare, account for the contract's exceptions: access time changed by the
module read, unavailable `stat_generation`, APFS directory link counts, and
`FSOPT_RETURN_REALDEV` physical device values.

Module-specific live cases:

- `ide_automation`: a safe `hooks.json` or `tasks.json` under a reachable home
  path; JSONC, malformed input, a matching symlink (target not read), and a file
  over the parse limit (BOUNDS: retained prefix, full length and whole-file
  SHA-1, not parsed).
- `git_hooks`: directory, pointer-file, linked-worktree, and safe `.git`
  symlink seeds. Compare hook paths, executable state, preview, and whole-file
  SHA-1 with read-only commands. A hook read, hook-directory, submodule-walk,
  config, or `commondir` error makes the status partial.
- `npm_packages`: a local project, a global package, a scoped package, an
  undeclared nested package on a real path, a safe package-slot symlink, a
  non-directory direct `@scope` entry, and a decoded parent name over the
  attribution-name limit
  ([orchestration contract](../../references/kangal-collection-orchestration/filesystem.md#darwin-filesystem-streaming)).
  Compare the complete `data.manifest`, `installed_by`, ownership, timestamps,
  and whole-manifest SHA-1 with read-only checks.
- `filesystem_timeline`: check free output space first (millions of records,
  several gigabytes). Compare files, directories, and symlinks with
  `/usr/bin/stat -f` and one bounded subtree with `/usr/sbin/mtree -c -p`.
  Without root, Full Disk Access, output space, or a complete run, record
  residual risk; documentation follows build-module's rule for a partial run
  ([Phase 3](../kangal-build-module/SKILL.md#phase-3-build-and-validate)).

```bash
/usr/bin/sudo -- '<ROOT_DIR>/kangal' collect -m filesystem_timeline -v -o '<ROOT_DIR>/filesystem_timeline.json.gz'
```

When test time permits, run the four filesystem consumers as one cohort, and a
narrower Unified Log consumer with `unifiedlogs`. Confirm one worker per source
and that a limit one smaller than the cohort fails before source work:

```bash
/usr/bin/sudo -- '<ROOT_DIR>/kangal' collect -m git_hooks,ide_automation,npm_packages,filesystem_timeline --concurrency 4 -v -o '<ROOT_DIR>/fs-cohort.json.gz'
/usr/bin/sudo -- '<ROOT_DIR>/kangal' collect -m unifiedlogs,<module_name> --concurrency 2 -v -o '<ROOT_DIR>/cohort.json.gz'
```

## Step 3: Verify Output

### 3a. Check Records and Status Counters

Verify from the output records, not from logs (logs are optional diagnostics,
[ACQ-9](../../references/kangal-module-conventions.md#acq-9-logging)):

- [ ] Home/candidate directories discovered correctly (records and status issues)
- [ ] Artifacts found at expected paths (`source_path`)
- [ ] Every error or skip is durable in a record or the `collection_status` counters ([OUT-7](../../references/kangal-module-conventions.md#out-7-errors-as-evidence))
- [ ] The count of records other than `collection_status` matches the status `records_emitted` counter (which includes `evidence_chunk` records; `chunks_emitted` is a subset)
- [ ] No permission-denied errors in the root + Full Disk Access run
- [ ] Each module has exactly one `collection_status` record, and it is the module's last record
- [ ] The status has the standard keys ([OUT-4](../../references/kangal-module-conventions.md#out-4-terminal-status-record)): `termination`, `partial`, `records_emitted`, `evidence_partial_emitted` and `source_issue_count` always; `source_errors`, `source_issues` and `source_issues_truncated` only when set; no banned key such as `status`, `warning` or `evidence_partial`
- [ ] Every other integer key of the status ends in `_emitted`, `_errors`, `_skipped`, `_excluded` or `_count` (or a unit such as `_ms`), except the OUT-4 shared key sets
- [ ] When `partial` is `true`, a standard field gives the reason: a `termination` other than `completed`, a `source_errors` entry, an issue, an `_errors` or `_skipped` counter above 0, or `evidence_partial_emitted` above 0
- [ ] `evidence_partial_emitted` equals the number of the module's records with `evidence_partial: true`
- [ ] Each `collection_error` record has `record_kind`, `source`, `error` (`<stage>: <error>`) and an optional `path`, its `event_time_desc` is `collection_time (source error)`, and its `source` is a key of the status `source_errors`
- [ ] Each `excluded_entry` record has `record_kind`, `path` and `reason`, and an `_excluded` counter counts it
- [ ] Both record kinds can have other descriptive keys from `Failure.Fields` or `Exclusion.Fields`. They do not have `stage`, `kind`, `evidence_partial`, or a standard key of the other record kind (`reason` on a `collection_error`; `source` or `error` on an `excluded_entry`)

Run these `jq` checks on the output (`/usr/bin/jq` ships with macOS 15 and
later):

```bash
# One status per module, and it is the module's last record: prints nothing when correct.
/usr/bin/gzip -dc <output_file>.json.gz | /usr/bin/jq -s -r '
  map(select(.module != "kangal_debug")) | group_by(.module)[]
  | select(([.[] | select(.data.record_kind == "collection_status")] | length) != 1
           or (.[-1].data.record_kind != "collection_status"))
  | "status problem: \(.[0].module)"'

# The standard keys of each status record.
/usr/bin/gzip -dc <output_file>.json.gz | /usr/bin/jq -c '
  select(.data.record_kind == "collection_status")
  | {module, termination: .data.termination, partial: .data.partial,
     records_emitted: .data.records_emitted,
     source_issue_count: .data.source_issue_count,
     source_errors: .data.source_errors,
     issues_listed: (.data.source_issues // [] | length),
     source_issues_truncated: .data.source_issues_truncated}'

# Banned keys on a status record: prints nothing when correct.
/usr/bin/gzip -dc <output_file>.json.gz | /usr/bin/jq -r '
  select(.data.record_kind == "collection_status")
  | .module as $m | .data | keys[]
  | select(IN("status", "record_type", "source_type", "warning", "error", "errors",
              "evidence_partial", "canceled", "cancelled", "context_error"))
  | "\($m): banned key \(.)"'

# The shape of collection_error and excluded_entry records: prints nothing when correct.
# Other descriptive keys (Failure.Fields, Exclusion.Fields) are allowed.
/usr/bin/gzip -dc <output_file>.json.gz | /usr/bin/jq -r '
  select(.data.record_kind == "collection_error" or .data.record_kind == "excluded_entry")
  | .module as $m | .data.record_kind as $k | .data
  | (if $k == "collection_error"
     then {required: ["source", "error"], forbidden: ["stage", "kind", "evidence_partial", "reason"]}
     else {required: ["path", "reason"], forbidden: ["stage", "kind", "evidence_partial", "source", "error"]} end) as $rule
  | (($rule.forbidden[] as $f | select(has($f)) | "\($m): \($k) has key \($f)"),
     ($rule.required[] as $r | select(has($r) | not) | "\($m): \($k) has no key \($r)"))'

# evidence_partial_emitted matches the records: prints nothing when correct.
/usr/bin/gzip -dc <output_file>.json.gz | /usr/bin/jq -s -r '
  map(select(.module != "kangal_debug")) | group_by(.module)[]
  | ([.[] | select(.data.evidence_partial == true)] | length) as $n
  | (.[] | select(.data.record_kind == "collection_status") | .data.evidence_partial_emitted) as $c
  | select($c != $n) | "\(.[0].module): evidence_partial_emitted \($c), records \($n)"'
```

The `Validate` check in `internal/collection/statustest` has the full list of
banned keys.

Record the record count per `record_kind` in "Data records observed". Record
the `collection_status` `termination`, `partial`, and counters, and each
`collection_error`, `excluded_entry`, partial, or `evidence_chunk` record kind, in
"Status/error records observed". The Step 3d script prints these summaries.

### 3b. Validate JSON Structure

Read the output file and verify:

```bash
# Pretty-print first record
/usr/bin/gzip -dc <output_file>.json.gz | /usr/bin/python3 -I -c 'import json, sys; print(json.dumps(json.loads(sys.stdin.readline()), indent=2))'
```

File output is gzip-compressed by default. Use a `.json.gz` extension for
live-test output. Use `--no-compression` only when the test specifically needs
plain JSONL.

Check these fields in every record, including `collection_status` records:

| Field | Expected |
|---|---|
| `module` | Matches `Name()` return value |
| `category` | Matches `Category()` return value |
| `hostname` | Current machine hostname |
| `username` | Directory-service account name; `""` for an account-less home, a home kept after a `dscl` failure, a record not tied to a home (the status record included), or a shared-source consumer record whose specification names no username source ([ACQ-6](../../references/kangal-module-conventions.md#acq-6-users-and-homes)) |
| `collected` | Recent UTC timestamp (RFC3339) |
| `tool` | `"kangal"` |
| `tool_version` | `"dev"` or git hash |
| `data` | Non-empty map |

For data records, also verify `source_path` points to the artifact and
`event_time_desc` describes the artifact timestamp, or is
`collection_time (<reason>)` when the item has none
([OUT-2](../../references/kangal-module-conventions.md#out-2-event-time)). For `collection_status`
records, verify that `event_time` equals `collected`, that `event_time_desc` is
`collection_time (status record)`, and that the status counters explain what was scanned, emitted, absent, unreadable,
unsupported, or failed. Do not require an artifact `source_path` on status
records unless the module intentionally emits one.

### 3c. Verify Data Completeness

For forensic soundness, check:

- [ ] **All artifact fields present**: Compare `data` keys against the actual artifact structure (e.g., open the SQLite DB in a viewer, or inspect the plist, and verify every column/key appears in the output)
- [ ] **Binary data formatted correctly**: Binary/BLOB fields follow [OUT-6](../../references/kangal-module-conventions.md#out-6-raw-evidence), or the [FIELD](../../references/kangal-module-conventions.md#field-field-naming) stand-in and `<container>_values` for a leaf inside a source container; only an existing module that already emits a shape the [known deviations](../../references/kangal-module-conventions.md#kangal-module-conventions) list may keep it
- [ ] **Timestamps formatted correctly**: Converted timestamps use flat [FIELD](../../references/kangal-module-conventions.md#field-field-naming) `<name>_time` and `<name>_raw` keys; only an existing module that already emits a shape the known deviations list may keep it
- [ ] **Values faithful** ([OUT-8](../../references/kangal-module-conventions.md#out-8-faithful-values), [OUT-2](../../references/kangal-module-conventions.md#out-2-event-time)): for each converted timestamp, decode one known source value independently (for example `/usr/bin/plutil -p`, or a SQLite `datetime()` with the source epoch offset on the private copy) and compare it with the emitted keys
- [ ] **No data loss**: NULL values preserved as `null`, empty strings preserved as `""`, zero values preserved as `0`
- [ ] **Shared filesystem observation complete**: Every candidate record preserves all walker fields and has every supported metadata key; `null` means unavailable, zero remains valid, and no separate availability lists are emitted
- [ ] **Source path accurate**: `source_path` points to the actual artifact file
- [ ] **Username correct**: for a module that discovers homes itself, matches the directory-service account name per [ACQ-6](../../references/kangal-module-conventions.md#acq-6-users-and-homes), not a home basename or the running user; otherwise as the specification names it, or `""`

### 3d. Build the Emitted Keys Inventory

Run this read-only script as the normal user on the copied output. It prints,
per `record_kind`, the record count and every key path under `data`,
recursively, with its JSON types. A key path is an RFC 6901 JSON Pointer
relative to `data` (`~` escaped as `~0`, `/` as `~1`), with `*` in place of
every list index, for example `/manifest/scripts/*`. It prints no values
except `termination`, `partial`, and the numeric status counters.

```bash
/usr/bin/python3 -I -c '
import collections, gzip, json, os, sys
def jtype(v):
    if v is None: return "null"
    if isinstance(v, bool): return "boolean"
    if isinstance(v, (int, float)): return "number"
    return {str: "string", list: "array", dict: "object"}[type(v)]
def esc(k): return k.replace("~", "~0").replace("/", "~1")
def walk(v, path, keys):
    if path: keys[path].add(jtype(v))
    if isinstance(v, dict):
        for k, c in v.items(): walk(c, path + "/" + esc(k), keys)
    elif isinstance(v, list):
        for c in v: walk(c, path + "/*", keys)
kinds = collections.defaultdict(lambda: collections.defaultdict(set))
counts, status = collections.Counter(), []
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW)
with gzip.open(os.fdopen(fd, "rb"), "rt", encoding="utf-8") as f:
    for line in f:
        data = json.loads(line).get("data") or {}
        kind = str(data.get("record_kind"))
        counts[kind] += 1
        walk(data, "", kinds[kind])
        if kind == "collection_status":
            status.append({k: v for k, v in data.items()
                           if k in ("termination", "partial") or jtype(v) == "number"})
for kind in sorted(kinds):
    print(f"{kind} ({counts[kind]} records)")
    for path in sorted(kinds[kind]):
        print("  " + path + ": " + "|".join(sorted(kinds[kind][path])))
for s in status: print("collection_status counters:", json.dumps(s, sort_keys=True))
' "${OUTPUT_DIR}/<module_name>.json.gz"
```

Copy the paths and types into the "Emitted keys" line. Replace each dynamic
key (a key named after a user, path, identifier, or source name) with a
pattern such as `/source_errors/<source>`, so no private key name is kept.

## Step 4: Edge Case Verification

### Permission Issues

If the module reads protected artifacts (e.g., under `~/Library`):

As an extra degradation check, or as the partial run when a root + Full Disk
Access run is impossible (Step 2):

```bash
# Run without root/Full Disk Access — should surface durable status/error records, not crash
${KANGAL_BINARY} collect -m <module_name> -v -o ${OUTPUT_DIR}/<module_name>-nonroot.json.gz
```

### Multiple Users

If the module discovers user homes itself
([ACQ-6](../../references/kangal-module-conventions.md#acq-6-users-and-homes);
a shared filesystem consumer's roots come from the provider instead, per the
[orchestration contract](../../references/kangal-collection-orchestration/filesystem.md#darwin-filesystem-streaming)):

Verify the records cover every home from both ACQ-6 sources (`dscl` accounts
and `/Users`), and that account-less homes appear as `home_without_account`
issues in the status record. After a `dscl` failure, expect its
`collection_error` and no `home_without_account` issues instead.

### Empty/Corrupt Artifacts

If possible, verify behavior when:
- Artifact file exists but is empty (0 bytes)
- Artifact file is corrupt/truncated
- Artifact directory exists but contains no relevant files

## Step 5: Confirm Parsing Completeness

Perform this step whenever the source artifact or command output is inspectable.
The agent should run the external tools, extract the source artifact's fields,
compare them against kangal's output, and report any gaps. Only fall back to
asking the user when the artifact requires special access such as Full Disk
Access or root. If completeness cannot be verified, record that as residual risk
before proceeding to documentation.

### Procedure

1. **Identify the `source_path`** from the first non-`collection_status` data record in kangal's output.
   If the run emits only `collection_status` or other status/error records, do not claim parsing completeness was verified; follow the status/error-only rule in [kangal-build-module Phase 3](../kangal-build-module/SKILL.md#live-evidence-and-privileged-runs) (also when this skill runs standalone): check for a code defect first, then ask the user. In a standalone run, this skill then writes the "Synthetic documentation fallback" and "User decision" lines.
2. **Extract all fields from the source artifact** using the appropriate tool below.
3. **Extract all source keys from kangal's output**, recursively under the module's Kangal-named container key ([FIELD](../../references/kangal-module-conventions.md#field-field-naming)).
4. **Diff the two sets.** Report any fields present in the source but missing from kangal's output.
5. **Spot-check values** on 1-2 records: compare a source row against the kangal record to verify no truncation, type coercion, or silent nullification.

### Tools and commands by artifact type

Run these as the normal user when the source is readable. A source that needs
root goes through a structured command proposal
([privileged runs](../kangal-build-module/SKILL.md#live-evidence-and-privileged-runs)),
which allows no pipeline and captures stdout only through its stdout-redirect
rule. Every command reads without writing near the source and loads no user
startup file (`sudo` keeps `HOME`): `python3` runs isolated (`-I`), and
`sqlite3` gets `-init /dev/null`. Kangal does not follow symlinks
implicitly
([ACQ-2](../../references/kangal-module-conventions.md#acq-2-reading-user-writable-paths)),
so immediately before a tool reads or copies a source file's contents, check
that the path names a regular file reached through no symlink:
`/usr/bin/stat -f '%HT' '<ancestor>' … '<file>'`
(with `/usr/bin/sudo --` for a root-only file), naming each path component
below the deepest ancestor reached only through root-owned directories, then
the file (`stat` reports each entry itself), must print `Directory` for every
ancestor and `Regular File` for the file; otherwise stop, or, when the module
resolves that symlink per ACQ-2, check and read the resolved path it records.
`sqlite3` writes sidecars even when it only reads (the `-shm`, or the rollback
of a hot `-journal`), so it runs as the normal user on a private copy in
`${OUTPUT_DIR}` of the database and each sidecar present (`-wal`, `-shm`,
`-journal`, as in
[ACQ-3](../../references/kangal-module-conventions.md#acq-3-sqlite)), named
`<copy>.db` plus the sidecar's own suffix (`<copy>.db-wal`, `<copy>.db-shm`,
`<copy>.db-journal`) so `sqlite3` pairs them, and opens that copy without
`-readonly`, as `chrome/downloads.go` opens its staged copy (ACQ-3). Use a `<copy>` basename new
to `${OUTPUT_DIR}` for each database: no `<copy>.db*` exists before you
create the first of them (a pre-created redirect target counts as that
creation), and you pre-create a target only for a file you copy, so no stale
sidecar is paired with it. Copy a readable file with
`/bin/cp -X '<file>' '${OUTPUT_DIR}/<copy>.db<suffix>'` (`<suffix>` is empty
for the database), and a root-only file
with `/usr/bin/sudo -- /bin/cat '<file>'` into a pre-created target of that
name under the stdout-redirect rule.

A plist, JSON or text artifact over the parse limit is not decoded
([BOUNDS](../../references/kangal-module-conventions.md#bounds-limits)
artifact retention): check its `_truncated`, `_original_length`, `_sha1` and
chunk records instead of its keys. A decoded structure omitted for record size
is replaced by chunked file bytes: check `<container>_truncated`,
`<container>_encoded_length` and the chunk records.

#### SQLite databases

```bash
# Extract all column names from every table the module reads
/usr/bin/sqlite3 -init /dev/null ${OUTPUT_DIR}/<copy>.db "PRAGMA table_info(<table_name>);"

# Dump one row for value comparison
/usr/bin/sqlite3 -init /dev/null ${OUTPUT_DIR}/<copy>.db "SELECT * FROM <table> LIMIT 1;" -header -json
```

Compare the PRAGMA column names against the keys under the Kangal-named container key (FIELD). Prefixed or flattened keys exist only as known deviations in existing modules.

#### Plist files

```bash
# Dump all keys and values
/usr/bin/plutil -p <source_path>

# For binary plists, convert to XML for full inspection
/usr/bin/plutil -convert xml1 -o ${OUTPUT_DIR}/kangal_plist_check.plist <source_path>  # unprivileged only; as root use -o - with the stdout-redirect rule
```

Compare every top-level and nested key from `plutil -p`, at the same depth, against the keys under the Kangal-named container key (FIELD).

#### JSON / config files

```bash
# Extract all key paths as JSON Pointers (RFC 6901, `*` for every list index,
# as in Step 3d), so a key "a.b" and a nested a -> b stay distinct; the top
# level can be any JSON value (ACQ-4)
# For the Kangal side, write the container object of one emitted record to
# ${OUTPUT_DIR}/kangal_container.json and run the same script on it
/usr/bin/python3 -I -c "
import json,os,sys
def esc(k):
    return k.replace('~','~0').replace('/','~1')
def paths(obj,prefix=''):
    yield prefix
    if isinstance(obj,dict):
        for k,v in obj.items():
            yield from paths(v, prefix+'/'+esc(k))
    elif isinstance(obj,list):
        for v in obj:
            yield from paths(v, prefix+'/*')
fd=os.open(sys.argv[1], os.O_RDONLY|os.O_NOFOLLOW)
print(sorted(p for p in set(paths(json.load(os.fdopen(fd)))) if p))
" <source_path>
```

Compare against the keys under the Kangal-named container key, recursively (FIELD); every source key must be present.

#### Directory enumeration

```bash
# Count entries kangal should have found
/bin/ls -1A <target_directory> | /usr/bin/wc -l

# Spot-check file metadata for one entry
/usr/bin/stat -f "size=%z uid=%u gid=%g mtime=%Sm" <specific_file>
```

Compare record count and metadata values against kangal's output.

#### System commands (LaunchAgents, services, etc.)

```bash
# Service status
/bin/launchctl print system/<label>

# Binary signing
/usr/bin/codesign --display --verbose=4 <binary_path>

# Executable notarization / Gatekeeper assessment
/usr/sbin/spctl --assess --type execute --verbose=4 --ignore-cache --no-cache <binary_path>

# Kernel-extension bundle assessment
/usr/sbin/spctl --assess --type kext --verbose=4 --ignore-cache --no-cache <kext_bundle_path>
```

### Reporting

After comparison, report the result as:

- **Complete** -- on a complete root + Full Disk Access run (never a partial run), every field in the source artifact appears in kangal's output with accurate values.
- **Gaps found** -- list each missing or mismatched field with the source value, what kangal emitted (or omitted), and the gap's cause. A gap from a code defect is fixed before documentation; a coverage gap from a partial run follows build-module's partial-run rule.
- **Not verified** -- the comparison could not run (no inspectable source, status/error-only output, or no access), or it ran on a partial run with no gap observed ([build-module partial-run rule](../kangal-build-module/SKILL.md#live-evidence-and-privileged-runs)); state why, and record it as residual risk.

Record the result in "Parsing completeness" (`complete`, `gaps found`, or
`not verified`). Record the value spot-checks, and the Step 3c value checks in
"Cross-check result".

## Verification Checklist

Before proceeding to documentation (kangal-document-module skill):

- [ ] Module appears in `kangal list` output
- [ ] Root + Full Disk Access collection produces records, or, when that run is impossible, the non-root partial run's residual risk is recorded (Step 2)
- [ ] Records and `collection_status` counters show the expected discovery and processing flow
- [ ] JSON output has all required record fields
- [ ] All artifact fields present in `data` (forensic completeness)
- [ ] Binary data, timestamps formatted correctly; timestamp, enum, and `event_time` values faithful (OUT-8)
- [ ] Shared-source consumers pass the live cases above, with one worker per source
- [ ] No crashes on permission-denied scenarios
- [ ] Module runs as part of its category group: `/usr/bin/sudo -- '<ROOT_DIR>/kangal' collect -m <category> -o '<ROOT_DIR>/<category>.json.gz'` (full sequence per the research section)
- [ ] Parsing completeness confirmed for inspectable sources, or residual risk recorded when access prevents verification (Step 5)
- [ ] Every Live-Test Notes line this skill owns is filled. "Evidence validity" is `current` only when the "Binary digest" binary was built from the "Implementation identity" tree and `kangal_fix_diff "<Implementation identity>" --name-only` (after `. ai-runbooks/scripts/kangal-checks.sh`; exit 2 is never a pass) lists no changed path outside `docs/`, `ai-runbooks/` and `mkdocs.yml` (module docs written after the live test do not invalidate it); otherwise `stale` or `unavailable` with the reason
- [ ] "Residual risk" lists every check above that was not verified, and why, and for `gaps found` each gap's cause (code defect or partial-run coverage)
