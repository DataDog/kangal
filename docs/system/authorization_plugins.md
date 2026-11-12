---
new: true
---
# Authorization Plugins

**Category**: system<br>
**Evidence type**: Directory enumeration + codesign + SQLite (authorization database)<br>
**Default paths**: `/Library/Security/SecurityAgentPlugins/`, `/System/Library/CoreServices/SecurityAgentPlugins/`, `/var/db/auth.db`, `/System/Library/Security/authorization.plist`<br>
**Source code**: `internal/modules/system/authorization_plugins.go`<br>
**Last updated**: 2026-10-22

## Description

### Evidence context

macOS can load authorization plug-ins during authentication through registered mechanisms.[^1][^2] A bundle and a registration do not prove execution. Signing display output is unverified metadata, not proof of signature validity.

### What Kangal collects

Kangal collects entries from the two plug-in directories and compares them with authorization mechanisms. It reports orphan references and coverage limits. Partial or fallback coverage can leave registrations unavailable.

## Tables used

Root mode queries the authorization database copy:

| Table | Usage |
|---|---|
| `rules` | right/rule labels (`name`), `created` / `modified` CFAbsoluteTime |
| `mechanisms` | pre-parsed `plugin`, `param`, `privileged` per mechanism |
| `mechanisms_map` | ordered join between rules and mechanisms (`ord`) |

## Record kinds

### `plugin`

One bundle or other directory entry, including symlink evidence and unreadable-entry evidence.

### `orphan_reference`

One registration without a known installed bundle or built-in provider. See the attribution limits below.

### `status`

Collection counters and correlation diagnostics. This module uses `status`; it does not use `collection_status`.

## Data formatting

- Authorization database timestamps (`right_created`, `right_modified`) are
  CFAbsoluteTime (seconds since 2001-01-01 UTC). Both the raw `value` and the
  `formatted` RFC3339Nano UTC rendering are preserved.
- `event_time` for plugin records is the bundle's filesystem creation time
  (falling back to modification time); `event_time_desc` states which one.
  Both are coarse, forgeable proxies for install/update time.
- `event_time` for orphan records is the right's `modified` time — a
  registration-change proxy — falling back to collection time when the right
  has no modification timestamp; `event_time_desc` states which.

**Coverage and interpretation**

When running as root (Kangal's normal mode), the module copies
`/var/db/auth.db` with its WAL sidecars to a temporary file and reads the
complete mechanism mapping from the copy — custom rights included
(`coverage_mode: full`). If the snapshot copy fails, the module does not
open the live SQLite database: even a read-only connection can create WAL/SHM
sidecars beside the source. It records the failure and uses the labeled
security-CLI fallback instead. Corrupt selected values are counted
(`skipped_rows`) without abandoning later valid rows. Recoverable fields,
original values, mapping IDs, and field diagnostics remain in status
`partial_rows`. Dangling `mechanisms_map` registrations with missing rights
or mechanisms are counted per mapping row (`dangling_rows`), with their
multiplicity and readable values preserved rather than hidden by the join.
Either condition, or an early iteration failure, sets `coverage_mode: partial`.
Per-row scan causes are retained in `read_errors`, and degradation notes and
counters survive a CLI fallback. Treat `dormant` conclusions under partial
coverage as limited to the successfully decoded registrations.

If the auth.db snapshot cannot be read (or kangal is run without root, which
is unsupported), the module falls back to the `security` CLI
(`coverage_mode: standard`). It takes every right *and rule*
whose class is `evaluate-mechanisms` in the static
`/System/Library/Security/authorization.plist` and reads each one live via
`security authorizationdb read`, as osquery does.[^3] Rules matter because
rights delegate to them, and auth.db stores both in its `rules` table, so the
root read already includes them. The macOS 26 policy plist defines six such
rules: `authenticate`, `entitled`, `kcunlock`, `localauthentication-context`,
`on-console`, and `psso-screensaver-authenticate`. A plugin registered in a
rule is reached indirectly, when a right that delegates to the rule (directly
or through another rule) is evaluated: `LocalAuthentication.bundle` is
referenced by no right, only by the `localauthentication-context` rule, and
`CryptoTokenKit.bundle` is also registered in `psso-screensaver-authenticate`.
A rule name in `referenced_by_rights` therefore means indirect invocation; the
right-to-rule delegation itself is not emitted.

Standard coverage is narrower than `full`:

- Only the static plist's evaluate-mechanisms set is read. Rights or rules
  registered at runtime by macOS components or third parties are not seen,
  and neither is a default entry whose static class is *not*
  `evaluate-mechanisms` but which was rewritten in auth.db to carry
  mechanisms — a plausible persistence technique that only `full` coverage
  reveals. Default evaluate-mechanisms entries are read live, so edits to
  their mechanism lists are seen. On one macOS 26 host,
  `FamilyControls.bundle` was `referenced` under `full` through
  `com.apple.familycontrols.loginwindow.override`, a right macOS created at
  runtime, but `dormant` under `standard`.
- If any right or rule read fails, `join_state: dormant` is withheld from
  every bundle, because the unreadable entry may hold the only reference.
  Status `rights_failed` counts the failures, `read_errors` keeps each one,
  and `referenced` verdicts and orphans from readable entries still stand.
  Registrations in the unreadable entries are unknown, so `mechanism_refs`
  and `orphan_reference` records are a lower bound.
- A policy plist with zero evaluate-mechanisms rights or rules is reported as
  empty `standard` coverage with a durable note — itself a tampering-relevant
  observation — not as a correlation failure.

So under `coverage_mode: standard`, `dormant` means "not referenced by any
entry in `rights_checked`" — check both fields before trusting it.

Signing facts are signals, not verdicts. A reported third-party signing
identity does not prove benign intent, and Apple's own binaries report
`TeamIdentifier=not set`, so `team_id` is omitted entirely when unset — an
attacker-controlled string can never mimic an absent value.[^2]

## Field reference

### `data.record_kind`

**Source:** Collector

One of the three kinds above.

**status conditions**

Cancellation, output failure, or failure to get the shared signing handle can prevent the final status record. A missing status record does not prove that no plugins exist.

### `data.coverage_mode`

**Source:** Correlation

`full`, `partial`, `standard`, or `unavailable`.

`full` (root: complete auth.db mechanism read, custom rights and rules
included), `partial` (root: skipped corrupt rows, dangling mappings, or an
early iteration stop; all recovered valid registrations are preserved),
`standard` (default mechanism-bearing rights and rules via the `security`
CLI: root runs after an auth.db read failure, or unsupported unprivileged
runs), or
`unavailable` (correlation failed; no `join_state` is emitted).

### `data.plugin_name`

**Source:** Directory entry

Directory entry name, including its suffix; plugin records only.

The bundle's file name (e.g. `CryptoTokenKit.bundle`). The mechanism join
looks up the registered label plus `.bundle` in each enumerated directory
and matches filesystem identity (`Lstat` / `SameFile`). This respects the
volume's case and Unicode normalization semantics without unconditional
case folding. Original registration spelling remains in `mechanism_refs.plugin`.
Lookup errors or an identity absent from the enumerated bundle set are
recorded in status `read_errors` rather than treated as missing bundles.

### `data.path`

**Source:** Directory entry

Full directory entry path; plugin records only.

Full path to the bundle. Also the record's `source_path`.

### `data.first_party`

**Source:** Configured directory

True for the system directory; not signature verification.

`true` for Apple's SIP-protected baseline
(`/System/Library/CoreServices/SecurityAgentPlugins/`), `false` for the
root-writable `/Library/Security/SecurityAgentPlugins/`. Location-based, not
signature-based — check `signing_status` for the reported signing metadata,
not a verified signature verdict.

### `data.entry_type`

**Source:** Lstat

`bundle`, `directory`, `file`, or `symlink`; Kangal does not include this field when metadata is unavailable.

`bundle`, `directory`, `file`, or `symlink`. Non-bundle entries in these
directories are anomalous and always recorded, never skipped. Only `bundle`
entries carry the signing fields. Plain files and directories carry
`signing_not_checked` instead; symlinks carry their target text, integrity
issue, and read error. They are not followed or inspected as bundles.
Non-bundle entries do not carry an installed-plugin `join_state`.

### `data.file`

**Source:** Lstat

Metadata in this reference; Kangal does not include this field on unreadable-entry records.

Standard file metadata map (path, mode, size, uid, gid, owner_user,
owner_group, mod_time, birth_time, hostname). `birth_time` is omitted when
the filesystem does not report one. For symlink entries, `file.symlink_target` appears only when the link text was read and is not empty.
A missing link target does not mean that the entry is not a symlink.

### `data.integrity_issues`

**Source:** Collector

Contains `symbolic_link` for symlink entries. These records keep file metadata and have no signing fields. The link target is included only when available.

### `data.read_error`

**Source:** Filesystem / collector

For a symlink, this gives the reason for missing signing information. It does not prove that Kangal read the link text.

For a stat failure, this contains the failure diagnostic. Such records have no `file`, `signing_status` or other signing fields.

### `data.signing_not_checked`

**Source:** Collector

Kangal includes this field for non-bundle files and directories.

### `data.signing_status`

**Source:** codesign

Signing classification; only for real bundle directories.

One of `signed-apple` (Apple platform signing leaf), `signed-third-party`
(any other authority chain, e.g. Developer ID), `adhoc`, `unsigned`, or
`signing-check-failed`. Strict enum for filtering; a signal, not a verdict.
These statuses are **embedded signature metadata, not integrity verdicts**:
`codesign --display` does not cryptographically verify the bundle, so a
bundle modified after signing still reports the status it was signed with.
`unsigned` is reported only when the codesign assessment itself said so; an
error joined with a directory-integrity failure stays
`signing-check-failed` with the full `signing_detail`.

### `data.signing_verified`

**Source:** Collector

False on every real bundle record, including unsigned and failed-inspection results. This module does not do cryptographic signature verification.

### `data.signing_source`

**Source:** codesign

Command provenance, usually `codesign --display --verbose=4`. Kangal does not include this field when inspection failed before a command ran. It is not a verification result.

### `data.signing_detail`

**Source:** codesign

Kangal includes this field only when the result is not empty.

Present on `signing-check-failed` and `unsigned`: why codesign could not
conclude — or concluded unsigned — including any joined
directory-integrity failure.

### `data.bundle_identifier`

**Source:** codesign

Kangal includes this field only when the result is not empty.

The bundle's signing identifier (e.g.
`com.apple.securityAgentPlugins.CryptoTokenKit`).

### `data.team_id`

**Source:** codesign

Kangal includes this field only when the result is not empty.

The Apple Developer Team ID. **Omitted entirely** when codesign reports
`not set` — an empty value can never be spoofed by a literal string.

### `data.signing_authorities`

**Source:** codesign

Authority chain, when not empty.

The full certificate chain, leaf first. Preserved raw so the
`signing_status` classification stays auditable.

### `data.referenced_by_rights`

**Source:** Correlation

Sorted unique labels; Kangal includes this field on referenced bundles.

(fallback)
Sorted list of rights that invoke this plugin (e.g.
`["system.login.console"]`). Despite the name, this includes
evaluate-mechanisms rules such as `psso-screensaver-authenticate` in every
coverage mode, because auth.db stores rights and rules in one `rules` table;
a rule name means the plugin is invoked indirectly, through rights or rules
that delegate to that rule. Present only when referenced; it is the quick
filter over `mechanism_refs`, which carries the complete evidence.

### `data.mechanism_refs`

**Source:** Correlation

Registrations on referenced bundles; shape below.

parsed mechanism strings (fallback)
One entry per registration of this plugin: `right`, `plugin` (original
registered spelling), `mechanism`, `privileged`, and — when the source
carries them — `ord` (evaluation order
within the right: auth.db `mechanisms_map.ord` or the zero-based CLI array
position) and the right's `right_created` /
`right_modified` timestamps (omitted when zero). Installed,
referenced plugins carry the same mechanism detail as orphan records:
right names alone are not enough to reconstruct what invokes the plugin.

### `data.join_state`

**Source:** Correlation

`referenced` or `dormant`, subject to the coverage limits below.

`referenced` (at least one right or rule invokes it) or `dormant` (no
checked right or rule does). Present only for real bundle directories. Absent when
`coverage_mode` is `unavailable`; `dormant` is also withheld when bundle
lookups are uncertain or when any security-CLI right or rule read failed
(status `rights_failed`). Under
`coverage_mode: standard`, `dormant` covers only the default rights and rules
listed in `rights_checked`; under `coverage_mode: partial`, only the successfully
decoded registrations. Skipped corrupt rows, unresolved mappings, or an early
iteration stop can hide additional references.

### `data.plugin`

**Source:** Registration / collector

Provider label for an orphan registration.

(fallback)
The registered plugin label, mechanism name, and privileged flag. In fallback
mode these are split from strings like `testAuthPlugin:login,privileged`.

### `data.mechanism`

**Source:** Registration / collector

Mechanism name for an orphan registration.

(fallback)
The registered plugin label, mechanism name, and privileged flag. In fallback
mode these are split from strings like `testAuthPlugin:login,privileged`.

### `data.right`

**Source:** Registration / collector

Right or rule label for an orphan registration.

The right or evaluate-mechanisms rule (e.g. `psso-screensaver-authenticate`)
holding the dangling registration.

### `data.basis`

**Source:** Registration / collector

Basis for attribution of an orphan registration.

Why this record was flagged as an orphan.

### `data.privileged`

**Source:** Registration

Orphan mechanism flag.

(fallback)
The registered plugin label, mechanism name, and privileged flag. In fallback
mode these are split from strings like `testAuthPlugin:login,privileged`.

### `data.mechanism_ord`

**Source:** Registration

Orphan order, when available.

the CLI `mechanisms` array (fallback)
Evaluation order of this mechanism within its right: which mechanism runs
first. Present only when the source carries an order.

### `data.raw_entry`

**Source:** Registration / collector

Original fallback mechanism string, including decoded entries, unknown options, duplicate tokens and original order. Included when available.

The same evidence occurs in installed-plugin `mechanism_refs` and status `unresolved_mechanism_refs`.

### `data.note`

**Source:** Registration / collector

Diagnostic note for a malformed registration. It can also occur in root mode for an empty or unsafe plugin label.

Labels with a path separator or NUL, or equal to `.` or `..`, are kept as evidence and never used for filesystem lookup.

### `data.right_created`

**Source:** auth.db

Right creation timestamp on an orphan record, when non-zero. CFAbsoluteTime uses raw `value` and UTC `formatted` members.

Invalid values keep `parse_error` and have no `formatted` member. Finite out-of-range values stay numeric; NaN and infinity use a string `value` and `value_encoding: "non-finite-float"`.

The same conversion rules are used for `right_modified` and timestamps in installed-plugin `mechanism_refs`; invalid timestamps do not remove records.

### `data.right_modified`

**Source:** auth.db

Right modification timestamp on an orphan record, when non-zero. It gives an approximate registration-change time.

See the [timestamp conversion rules](#dataright_created). Invalid modification times use collection time for the orphan’s `event_time`, with an invalid-time explanation in `event_time_desc`.

### `data.directories`

**Source:** Configuration

Source roots examined; each has `path` (string) and `first_party` (boolean).

### `data.dirs_scanned`

**Source:** Collection counters

Directories successfully read.

### `data.dirs_absent`

**Source:** Collection counters

Missing directories.

### `data.plugins`

**Source:** Collection counters

Real non-symlink bundle directories.

### `data.entries`

**Source:** Collection counters

Attempts to output entries, including anomalies and unreadable entries.

### `data.symlinks`

**Source:** Collection counters

Symlink entries.

### `data.signing_failed`

**Source:** Collection counters

Bundle signing checks that failed.

### `data.unreadable`

**Source:** Collection counters

Entries whose metadata could not be read.

### `data.mechanisms`

**Source:** Collection counters

Recovered registrations.

### `data.orphans`

**Source:** Collection counters

Orphan record attempts.

### `data.skipped_rows`

**Source:** Collection counters

Rows with scan or conversion failures.

### `data.dangling_rows`

**Source:** Collection counters

Mappings with a missing join side.

### `data.non_bundle_provider_refs`

**Source:** Collection counters

Known built-in provider references.

### `data.unresolved_mechanisms`

**Source:** Collection counters

References without known bundle attribution; Kangal includes this field when inspection is incomplete.

### `data.correlation_lookup_errors`

**Source:** Collection counters

Failed bundle lookups; Kangal includes this field when nonzero.

### `data.rights_failed`

**Source:** Collection counters

Failed CLI right or rule reads; Kangal includes this field when nonzero.

### `data.plugins_present`

**Source:** Collection state

True if a bundle was seen; false only after full inspection; otherwise null.

### `data.rights_checked`

**Source:** Correlation

Successfully read labels; Kangal does not include this field when empty.

### `data.correlation_error`

**Source:** Correlation

Failure or coverage explanation; Kangal does not include this field when empty.

### `data.correlation_note`

**Source:** Correlation

Failure or coverage explanation; Kangal does not include this field when empty.

### `data.partial_rows`

**Source:** Source diagnostics

Kangal includes this field when not empty; shapes below.

### `data.dir_errors`

**Source:** Source diagnostics

Kangal includes this field when not empty; shapes below.

### `data.read_errors`

**Source:** Source diagnostics

Kangal includes this field when not empty; shapes below.

### `data.unresolved_mechanism_refs`

**Source:** Source diagnostics

Kangal includes this field when not empty; shapes below.

### `data.file.path`

**Source:** Lstat / owner lookup

File path.

### `data.file.mode`

**Source:** Lstat / owner lookup

File permissions in octal text.

### `data.file.mod_time`

**Source:** Lstat / owner lookup

File modification timestamp.

### `data.file.owner_user`

**Source:** Lstat / owner lookup

Owner user name.

### `data.file.owner_group`

**Source:** Lstat / owner lookup

Owner group name.

### `data.file.hostname`

**Source:** Lstat / owner lookup

Host name.

### `data.file.size`

**Source:** Lstat / owner lookup

File size in bytes.

### `data.file.uid`

**Source:** Lstat / owner lookup

Numeric owner user ID.

### `data.file.gid`

**Source:** Lstat / owner lookup

Numeric owner group ID.

### `data.file.birth_time`

**Source:** Lstat / owner lookup

Birth timestamp, when available.

### `data.file.symlink_target`

**Source:** Lstat / owner lookup

Link text, only when read and not empty.

### `data.mechanism_refs[]`

**Source:** Source artifact

The registration table applies to `data.mechanism_refs[]` and `data.unresolved_mechanism_refs[]`.

Each timestamp object has `value` (number, or string for a non-finite number).
Valid values also have `formatted` (string, RFC3339Nano UTC).
Invalid values have `parse_error` (string) and no `formatted`.
Non-finite values also have `value_encoding` (string, `non-finite-float`).

Each `data.partial_rows[]` object has the following fields. These mappings have errors. They do not prove orphan registration.

`raw_values` always has `mapping_r_id`, `mapping_m_id`, `right`, `right_created`, `right_modified`, `plugin`, `mechanism`, `privileged`, and `ord`.
Each value is null, boolean, number, string, or an encoded object. Selected NULLs stay null.
Encoded objects have these exact shapes:

| Source value | Object keys and JSON types | Meaning |
|---|---|---|
| Bytes | `base64`: string; `hex`: string; `length`: integer; `value_encoding`: string (`bytes`) | Two encodings of the original bytes and their byte count. |
| Invalid UTF-8 text | `base64`: string; `length`: integer; `value_encoding`: string (`invalid-utf8-text`) | Original text bytes and byte count. |
| Non-finite number | `value`: string; `value_encoding`: string (`non-finite-float`) | Text form of the original number. |

### `data.mechanism_refs[].right`

**Source:** Registration

Right or rule label, original provider label, and mechanism name.

### `data.mechanism_refs[].plugin`

**Source:** Registration

Right or rule label, original provider label, and mechanism name.

### `data.mechanism_refs[].mechanism`

**Source:** Registration

Right or rule label, original provider label, and mechanism name.

### `data.unresolved_mechanism_refs[].right`

**Source:** Registration

Right or rule label, original provider label, and mechanism name.

### `data.unresolved_mechanism_refs[].plugin`

**Source:** Registration

Right or rule label, original provider label, and mechanism name.

### `data.unresolved_mechanism_refs[].mechanism`

**Source:** Registration

Right or rule label, original provider label, and mechanism name.

### `data.mechanism_refs[].privileged`

**Source:** Registration

Privileged flag.

### `data.unresolved_mechanism_refs[].privileged`

**Source:** Registration

Privileged flag.

### `data.mechanism_refs[].ord`

**Source:** Mapping or CLI position

Evaluation order, when available.

### `data.unresolved_mechanism_refs[].ord`

**Source:** Mapping or CLI position

Evaluation order, when available.

### `data.mechanism_refs[].right_created`

**Source:** auth.db

Timestamp objects, when nonzero.

### `data.mechanism_refs[].right_modified`

**Source:** auth.db

Timestamp objects, when nonzero.

### `data.unresolved_mechanism_refs[].right_created`

**Source:** auth.db

Timestamp objects, when nonzero.

### `data.unresolved_mechanism_refs[].right_modified`

**Source:** auth.db

Timestamp objects, when nonzero.

### `data.mechanism_refs[].raw_entry`

**Source:** CLI

Original entry, when available, including an empty original string.

### `data.unresolved_mechanism_refs[].raw_entry`

**Source:** CLI

Original entry, when available, including an empty original string.

### `data.mechanism_refs[].note`

**Source:** Collector

Diagnostic note, when not empty.

### `data.unresolved_mechanism_refs[].note`

**Source:** Collector

Diagnostic note, when not empty.

### `data.dir_errors[].dir`

**Source:** Filesystem

Directory path and failure.

### `data.dir_errors[].error`

**Source:** Filesystem

Directory path and failure.

### `data.read_errors[].error`

**Source:** Source operation

Failure message.

### `data.read_errors[].right`

**Source:** CLI or database

Label, when recovered.

### `data.read_errors[].source`

**Source:** Database

Database path on scan errors.

### `data.read_errors[].plugin`

**Source:** Bundle lookup

Provider label and failed lookup path; lookup errors only.

### `data.read_errors[].path`

**Source:** Bundle lookup

Provider label and failed lookup path; lookup errors only.

### `data.read_errors[].raw_output`

**Source:** CLI

Failed command output; CLI errors only.

### `data.read_errors[].raw_output.base64`

**Source:** CLI bytes

Base64 prefix, up to 64 KiB.

### `data.read_errors[].raw_output.length`

**Source:** CLI bytes

Total observed byte count.

### `data.read_errors[].raw_output.captured_length`

**Source:** CLI bytes

Stored prefix byte count.

### `data.read_errors[].raw_output.truncated`

**Source:** Collector

Stored prefix is shorter than observed output.

### `data.partial_rows[].source`

**Source:** Database

Source database path.

### `data.partial_rows[].mapping_r_id`

**Source:** Mapping

Decoded right and mechanism IDs; Kangal does not include these fields if conversion fails.

### `data.partial_rows[].mapping_m_id`

**Source:** Mapping

Decoded right and mechanism IDs; Kangal does not include these fields if conversion fails.

### `data.partial_rows[].right`

**Source:** Joined row

Decoded labels; Kangal does not include a field if its source value is missing or invalid.

### `data.partial_rows[].plugin`

**Source:** Joined row

Decoded labels; Kangal does not include a field if its source value is missing or invalid.

### `data.partial_rows[].mechanism`

**Source:** Joined row

Decoded name or selected NULL; Kangal does not include this field on failed non-null conversion.

### `data.partial_rows[].right_created`

**Source:** Joined row

Timestamp object after numeric conversion; otherwise original-value form below. Kangal does not include this field for NULL.

### `data.partial_rows[].right_modified`

**Source:** Joined row

Timestamp object after numeric conversion; otherwise original-value form below. Kangal does not include this field for NULL.

### `data.partial_rows[].privileged`

**Source:** Joined row

Boolean after integer conversion; otherwise original-value form. Kangal does not include this field for NULL.

### `data.partial_rows[].ord`

**Source:** Mapping

Integer after conversion; otherwise original-value form.

### `data.partial_rows[].raw_values`

**Source:** Selected database values

All nine selected values, before conversion.

### `data.partial_rows[].missing`

**Source:** Join

Missing join sides: `right` and/or `mechanism`; Kangal does not include this field when empty.

### `data.partial_rows[].field_errors`

**Source:** Conversion

Field diagnostics; Kangal does not include this field when empty.

### `data`

**Source:** Module output

Kangal includes conditional fields only when the stated condition applies.

A mechanism registration whose plugin bundle exists in neither
SecurityAgentPlugins directory and is not a known builtin provider
(`builtin`, whose mechanisms run inside authd). `loginwindow` mechanisms are
served by `SecurityAgentPlugins/loginwindow.bundle`, so they correlate with
that bundle and orphan when it is missing. Suggests a plugin was deleted after
registration — or a provider this build does not recognize; `basis` states
the reasoning so the record is auditable. Only a genuine, non-symlink
`.bundle` directory counts as installed: a plain file or directory merely
named like a plugin does not suppress the orphan signal. When a
SecurityAgentPlugins directory cannot be fully enumerated (see `dir_errors`
or unreadable-entry records), or bundle lookups are uncertain (see
`correlation_lookup_errors` and `read_errors`), orphan evaluation is skipped
and the reason is
recorded in the status `correlation_note` — "presence unknown" must not
become a false deletion signal. Malformed registrations with an empty plugin
label are also emitted as `orphan_reference`; their `note` distinguishes them
from a missing-bundle registration.

The module attempts one final status record if execution reaches that step.
Cancellation, output failure, or signing-handle acquisition failure can prevent it.
The record distinguishes bundles seen, bundles known to be missing, and bundles whose availability is unknown.
Carries `directories`, `dirs_scanned`, `dirs_absent`, `plugins`,
`plugins_present`, `entries`, `symlinks`, `signing_failed`, `unreadable`, `mechanisms`,
`orphans`, `skipped_rows` (corrupt auth.db rows whose scan or field decoding failed),
`dangling_rows` (mapping rows with a missing right or mechanism),
`coverage_mode`, `rights_checked` (successfully read rights and
evaluate-mechanisms rules used for correlation; in `full` mode, only those
with at least one mechanism mapping in the snapshot, so a default entry with
no mappings such as `system.login.done` is not listed), and
`non_bundle_provider_refs` (decoded builtin provider
mechanisms deliberately excluded from orphan flagging, counted independently
of directory completeness). Also carries `correlation_error` and
`correlation_note` (e.g. auth.db snapshot copy failed and CLI fallback was
used without opening the live database, or orphan evaluation was skipped
because directory enumeration or bundle lookup was incomplete),
`correlation_lookup_errors` (when nonzero), `rights_failed` (security-CLI
right or rule reads that failed, when nonzero; `dormant` is withheld),
`dir_errors`, `read_errors`.
`plugins` counts only real non-symlink bundle directories, and
`plugins_present` is `true` when at least one bundle was observed, `false`
only when complete inspection found no bundles, and `null` (unknown) when
no bundle was confirmed but enumeration, metadata reads, or bundle lookups
were incomplete. `entries` counts all emitted
entry evidence, including bundles, stray files, plain directories,
symlinks, and unreadable entries. An anomaly-only directory therefore does
not claim that plugins are installed. Unreadable entry records still
increment `entries` and `unreadable`; they never inflate the proven bundle
count or turn unknown presence into a false absence claim.

Failed CLI reads (rights or rules) retain `right` (the label), `error`, and a `raw_output` map in
`read_errors`. The map stores a lossless base64 prefix of up to 64 KiB,
original byte `length`, `captured_length`, and an explicit `truncated` flag.
Empty, non-UTF-8, NUL-containing, and malformed plist output remain durable
evidence. Command buffering is independently capped at 1 MiB while stdout
and stderr continue to drain and their observed byte count is retained.
Exceeding that capture bound is a read failure even when the command exits
successfully; incomplete output is not parsed as a complete right. The
64 KiB limit bounds the prefix stored in failure evidence. Bundle lookup
diagnostics retain the original
`plugin`, lookup `path`, and `error`.

Auth.db `read_errors` retain the source path, the right label when recovered,
and the underlying scan error. Both auth.db counters and these diagnostics
remain present when the module subsequently uses the CLI fallback.

`partial_rows` preserves damaged or dangling selected mappings without
claiming that they are proven orphan registrations. Each entry includes the
source, available decoded fields, mapping IDs, original `raw_values` (including
explicit NULLs), absent join sides in `missing`, and conversion diagnostics
in `field_errors` when applicable. Binary originals use labeled base64/hex
and byte length; non-finite numbers use an explicitly labeled string form.

When directory enumeration or bundle lookup is incomplete,
`unresolved_mechanisms` counts recovered non-provider references whose
bundle attribution could not be established, and `unresolved_mechanism_refs`
retains their full selected details. These are unknown-attribution references,
not deletion evidence; `orphans` remains zero until absence is supported.
Already-correlated references stay on their installed-plugin records.

### `data.right_created.value`

**Source:** Authorization database timestamp conversion

Raw timestamp value; a non-finite value uses a string.

### `data.right_modified.value`

**Source:** Authorization database timestamp conversion

Raw timestamp value; a non-finite value uses a string.

### `data.mechanism_refs[].right_created.value`

**Source:** Authorization database timestamp conversion

Raw timestamp value; a non-finite value uses a string.

### `data.mechanism_refs[].right_modified.value`

**Source:** Authorization database timestamp conversion

Raw timestamp value; a non-finite value uses a string.

### `data.unresolved_mechanism_refs[].right_created.value`

**Source:** Authorization database timestamp conversion

Raw timestamp value; a non-finite value uses a string.

### `data.unresolved_mechanism_refs[].right_modified.value`

**Source:** Authorization database timestamp conversion

Raw timestamp value; a non-finite value uses a string.

### `data.partial_rows[].right_created.value`

**Source:** Authorization database timestamp conversion

Raw timestamp value; a non-finite value uses a string.

### `data.partial_rows[].right_modified.value`

**Source:** Authorization database timestamp conversion

Raw timestamp value; a non-finite value uses a string.

### `data.right_created.formatted`

**Source:** Authorization database timestamp conversion

UTC RFC3339Nano time for a valid timestamp.

### `data.right_modified.formatted`

**Source:** Authorization database timestamp conversion

UTC RFC3339Nano time for a valid timestamp.

### `data.mechanism_refs[].right_created.formatted`

**Source:** Authorization database timestamp conversion

UTC RFC3339Nano time for a valid timestamp.

### `data.mechanism_refs[].right_modified.formatted`

**Source:** Authorization database timestamp conversion

UTC RFC3339Nano time for a valid timestamp.

### `data.unresolved_mechanism_refs[].right_created.formatted`

**Source:** Authorization database timestamp conversion

UTC RFC3339Nano time for a valid timestamp.

### `data.unresolved_mechanism_refs[].right_modified.formatted`

**Source:** Authorization database timestamp conversion

UTC RFC3339Nano time for a valid timestamp.

### `data.partial_rows[].right_created.formatted`

**Source:** Authorization database timestamp conversion

UTC RFC3339Nano time for a valid timestamp.

### `data.partial_rows[].right_modified.formatted`

**Source:** Authorization database timestamp conversion

UTC RFC3339Nano time for a valid timestamp.

### `data.right_created.parse_error`

**Source:** Authorization database timestamp conversion

Invalid timestamp diagnostic; no formatted value is available.

### `data.right_modified.parse_error`

**Source:** Authorization database timestamp conversion

Invalid timestamp diagnostic; no formatted value is available.

### `data.mechanism_refs[].right_created.parse_error`

**Source:** Authorization database timestamp conversion

Invalid timestamp diagnostic; no formatted value is available.

### `data.mechanism_refs[].right_modified.parse_error`

**Source:** Authorization database timestamp conversion

Invalid timestamp diagnostic; no formatted value is available.

### `data.unresolved_mechanism_refs[].right_created.parse_error`

**Source:** Authorization database timestamp conversion

Invalid timestamp diagnostic; no formatted value is available.

### `data.unresolved_mechanism_refs[].right_modified.parse_error`

**Source:** Authorization database timestamp conversion

Invalid timestamp diagnostic; no formatted value is available.

### `data.partial_rows[].right_created.parse_error`

**Source:** Authorization database timestamp conversion

Invalid timestamp diagnostic; no formatted value is available.

### `data.partial_rows[].right_modified.parse_error`

**Source:** Authorization database timestamp conversion

Invalid timestamp diagnostic; no formatted value is available.

### `data.right_created.value_encoding`

**Source:** Authorization database timestamp conversion

`non-finite-float` for a non-finite value.

### `data.right_modified.value_encoding`

**Source:** Authorization database timestamp conversion

`non-finite-float` for a non-finite value.

### `data.mechanism_refs[].right_created.value_encoding`

**Source:** Authorization database timestamp conversion

`non-finite-float` for a non-finite value.

### `data.mechanism_refs[].right_modified.value_encoding`

**Source:** Authorization database timestamp conversion

`non-finite-float` for a non-finite value.

### `data.unresolved_mechanism_refs[].right_created.value_encoding`

**Source:** Authorization database timestamp conversion

`non-finite-float` for a non-finite value.

### `data.unresolved_mechanism_refs[].right_modified.value_encoding`

**Source:** Authorization database timestamp conversion

`non-finite-float` for a non-finite value.

### `data.partial_rows[].right_created.value_encoding`

**Source:** Authorization database timestamp conversion

`non-finite-float` for a non-finite value.

### `data.partial_rows[].right_modified.value_encoding`

**Source:** Authorization database timestamp conversion

`non-finite-float` for a non-finite value.

### `data.directories[].path`

**Source:** Configured source roots

Directory path examined by the module.

### `data.directories[].first_party`

**Source:** Configured source roots

True for the system directory; this does not verify a signature.

## Retention period

Not applicable to installed bundles (they persist until removed). The
authorization database also keeps a `rules_history` audit table of right
changes; this module does not read it yet.

## Example output

Plugin record from a root run (`coverage_mode: full`; collected under the
supported run conditions, root with Full Disk Access). `ord` comes from the
auth.db snapshot; `raw_entry` appears only in fallback mode. The
`psso-screensaver-authenticate` entry is an evaluate-mechanisms rule, not a
right. First-party bundle; hostname anonymised:

```json
{
  "module": "authorization_plugins",
  "category": "system",
  "collection_id": "15e28861-9543-44da-966d-42070dd96661",
  "hostname": "john-mac",
  "username": "root",
  "collected": "2026-10-08T09:23:28.295075Z",
  "event_time": "2026-08-13T02:51:55Z",
  "event_time_desc": "file creation time",
  "source_path": "/System/Library/CoreServices/SecurityAgentPlugins/CryptoTokenKit.bundle",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "bundle_identifier": "com.apple.securityAgentPlugins.CryptoTokenKit",
    "coverage_mode": "full",
    "entry_type": "bundle",
    "file": {
      "birth_time": "2026-08-13T02:51:55Z",
      "gid": 0,
      "hostname": "john-mac",
      "mod_time": "2026-08-13T02:51:55Z",
      "mode": "0755",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/System/Library/CoreServices/SecurityAgentPlugins/CryptoTokenKit.bundle",
      "size": 96,
      "uid": 0
    },
    "first_party": true,
    "join_state": "referenced",
    "mechanism_refs": [
      {
        "mechanism": "login",
        "ord": 1,
        "plugin": "CryptoTokenKit",
        "privileged": false,
        "right": "psso-screensaver-authenticate",
        "right_created": {
          "formatted": "2025-12-17T17:14:44.395822048Z",
          "value": 787684484.395822
        },
        "right_modified": {
          "formatted": "2025-12-17T17:14:44.395822048Z",
          "value": 787684484.395822
        }
      },
      {
        "mechanism": "login",
        "ord": 15,
        "plugin": "CryptoTokenKit",
        "privileged": false,
        "right": "system.login.console",
        "right_created": {
          "formatted": "2025-12-17T17:14:44.395822048Z",
          "value": 787684484.395822
        },
        "right_modified": {
          "formatted": "2025-12-17T17:14:44.395822048Z",
          "value": 787684484.395822
        }
      },
      {
        "mechanism": "login",
        "ord": 0,
        "plugin": "CryptoTokenKit",
        "privileged": false,
        "right": "system.login.screensaver.unlock",
        "right_created": {
          "formatted": "2025-12-17T17:14:44.395822048Z",
          "value": 787684484.395822
        },
        "right_modified": {
          "formatted": "2025-12-17T17:14:44.395822048Z",
          "value": 787684484.395822
        }
      }
    ],
    "path": "/System/Library/CoreServices/SecurityAgentPlugins/CryptoTokenKit.bundle",
    "plugin_name": "CryptoTokenKit.bundle",
    "record_kind": "plugin",
    "referenced_by_rights": [
      "psso-screensaver-authenticate",
      "system.login.console",
      "system.login.screensaver.unlock"
    ],
    "signing_authorities": [
      "macOS Software Signing",
      "Apple Code Signing Certification Authority",
      "Apple Root CA"
    ],
    "signing_source": "codesign --display --verbose=4",
    "signing_status": "signed-apple",
    "signing_verified": false
  }
}
```

Status record from the same run. `rights_checked` includes the default rules
and the runtime-created `com.apple.familycontrols.loginwindow.override` right,
and omits `system.login.done`, whose default entry has no mechanisms;
`non_bundle_provider_refs` counts only `builtin` mechanisms:

```json
{
  "module": "authorization_plugins",
  "category": "system",
  "collection_id": "15e28861-9543-44da-966d-42070dd96661",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-10-08T09:23:28.295075Z",
  "event_time": "2026-10-08T09:23:28.295075Z",
  "event_time_desc": "authorization_plugins collection status at collection time",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "coverage_mode": "full",
    "dangling_rows": 0,
    "directories": [
      {
        "first_party": false,
        "path": "/Library/Security/SecurityAgentPlugins"
      },
      {
        "first_party": true,
        "path": "/System/Library/CoreServices/SecurityAgentPlugins"
      }
    ],
    "dirs_absent": 0,
    "dirs_scanned": 2,
    "entries": 12,
    "mechanisms": 63,
    "non_bundle_provider_refs": 32,
    "orphans": 0,
    "plugins": 12,
    "plugins_present": true,
    "record_kind": "status",
    "rights_checked": [
      "authenticate",
      "com.apple.KerberosAgent",
      "com.apple.builtin.confirm-access",
      "com.apple.builtin.confirm-access-password",
      "com.apple.builtin.generic-new-passphrase",
      "com.apple.builtin.generic-unlock",
      "com.apple.builtin.sc-kc-new-passphrase",
      "com.apple.familycontrols.loginwindow.override",
      "entitled",
      "kcunlock",
      "localauthentication-context",
      "on-console",
      "psso-screensaver-authenticate",
      "system.disk.unlock",
      "system.keychain.create.loginkc",
      "system.login.console",
      "system.login.filevault",
      "system.login.fus",
      "system.login.screensaver.unlock",
      "system.restart",
      "system.shutdown"
    ],
    "signing_failed": 0,
    "skipped_rows": 0,
    "symlinks": 0,
    "unreadable": 0
  }
}
```

## References

[^1]: [theevilbit, "Beyond the good ol' LaunchAgents – 28 – Authorization Plugins"](https://theevilbit.github.io/beyond/beyond_0028/) — install location, mechanism registration format, `authorizationhosthelper` hardening on modern macOS.
[^2]: [Chris Ross (SpecterOps), "Persistent Credential Theft with Authorization Plugins"](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65) — abuse case, plugin structure, what registration does and does not prove.
[^3]: [osquery, `authorizations.mm`](https://github.com/osquery/osquery/blob/master/osquery/tables/system/darwin/authorizations.mm) — enumerates the keys of both the `rights` and `rules` dictionaries of the static `authorization.plist` and calls `AuthorizationRightGet` on each; the limits of that default baseline.

- [Apple, `codesign(1)` man page](https://www.unix.com/man-page/osx/1/codesign/) — signing verification fields (`Authority=`, `Identifier=`, `TeamIdentifier=`).
- [Objective-See, KnockKnock](https://objective-see.com/products/knockknock.html) — comparable authorization-plugin persistence scan used as a cross-check.
