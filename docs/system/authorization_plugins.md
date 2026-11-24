# Authorization Plugins

**Category**: system<br>
**Evidence type**: Directory enumeration + codesign + SQLite (authorization database)<br>
**Default paths**: `/Library/Security/SecurityAgentPlugins/`, `/System/Library/CoreServices/SecurityAgentPlugins/`, `/var/db/auth.db`, `/System/Library/Security/authorization.plist`<br>
**Source code**: `internal/modules/system/authorization_plugins.go`<br>
**Last updated**: 2026-11-20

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

### `partial_mapping_row`

One damaged or dangling auth.db mapping row. The record keeps every readable value of the row. It does not prove an orphan registration. A row with values that Kangal cannot decode has `evidence_partial: true` and gives an issue of kind `partial_row`. A dangling row keeps all of its values, so it does not set `partial`.

### `unreadable_mapping_row`

One auth.db mapping row that the database driver cannot deliver. `source` is the auth.db path, and `scan_error` is the scan error. The record has `evidence_partial: true` and gives an issue of kind `row_scan`.

### `unreadable_right`

One right or rule that the security CLI cannot read or parse. `right` is the label, `read_error` is the error, and `raw_output` keeps the command output. The record has `evidence_partial: true` and gives an issue of kind `right_read`.

### `plugin_lookup`

One plugin label whose bundle lookup failed. `plugin` is the label, `path` is the lookup path, and `lookup_error` is the error. The record has `evidence_partial: true` and gives an issue of kind `bundle_lookup`.

### `collection_error`

One failed whole source, in the standard [`collection_error` shape](../output/status-record.md): a plugin directory, the auth.db database, or the security CLI fallback. `data.error` starts with the stage. For a directory, the stage is `stat`, `check` or `read directory`. `check` is a symlink or a path that is not a directory. The stage is `read` for auth.db and `read rights` for the security CLI. A cancellation does not give this record.

### `collection_status`

The last record of each run is the standard [status record](../output/status-record.md).

This module adds:

- `directories`, `coverage_mode`, `plugins_present`, `rights_checked`, `unresolved_mechanism_refs` and `note`.
- `dirs_scanned_count`, `dirs_excluded`, `plugins_count`, `entries_emitted`, `symlinks_count`, `signing_failed_count`, `entry_read_errors`.
- `mechanisms_count`, `orphans_emitted`, `rows_skipped`, `dangling_rows_count`, `partial_rows_emitted`, `non_bundle_provider_refs_count`, `correlation_lookup_errors`, `right_read_errors`, `unresolved_mechanisms_count`.
- `source_errors` keys: a plugin directory path, `/var/db/auth.db` (the auth.db read failed) and `security` (the security CLI fallback failed). Each key has a `collection_error` record.
- When the auth.db row iteration stops after some rows, `source_errors["/var/db/auth.db"]` is `iterate: <error>`. The rows read before the error stay, and `partial` is true. This entry has no `collection_error` record.
- Issue kinds: `entry_read`, `right_read`, `row_scan`, `bundle_lookup` and `partial_row`. Each issue has a `plugin`, `unreadable_right`, `unreadable_mapping_row`, `plugin_lookup` or `partial_mapping_row` record with the full evidence.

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
- `collection_error`, `partial_mapping_row`, `unreadable_mapping_row`,
  `unreadable_right`, `plugin_lookup` and `collection_status` records use
  collection time as `event_time`.

**Coverage and interpretation**

When running as root (Kangal's normal mode), the module copies
`/var/db/auth.db` with its WAL sidecars to a temporary file and reads the
complete mechanism mapping from the copy — custom rights included
(`coverage_mode: full`). If the snapshot copy fails, the module does not
open the live SQLite database: even a read-only connection can create WAL/SHM
sidecars beside the source. It records the failure and uses the labeled
security-CLI fallback instead. Corrupt selected values are counted
(`rows_skipped`) without abandoning later valid rows. Recoverable fields,
original values, mapping IDs, and field diagnostics remain in
`partial_mapping_row` records. Dangling `mechanisms_map` registrations with missing rights
or mechanisms are counted per mapping row (`dangling_rows_count`), with their
multiplicity and readable values preserved rather than hidden by the join.
Either condition, or an early iteration failure, sets `coverage_mode: partial`.
Per-row scan causes are retained in `unreadable_mapping_row` records, and degradation notes and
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
  Status `right_read_errors` counts the failures, an `unreadable_right` record keeps each one,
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

One of the five kinds above.

**collection_status conditions**

The status record is the last record of each run. A sink failure can prevent it. A missing status record does not prove that no plugins exist.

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
recorded as `plugin_lookup` records and `bundle_lookup` issues rather than treated as missing bundles.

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
signature-based — check `signing_status` for the signing classification.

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

For a stat failure, this contains the failure diagnostic. Such records have no `file`, `signing_status` or other signing fields. They have `evidence_partial: true` and give an issue of kind `entry_read`.

On `unreadable_right`, this is the security CLI read or parse error.

### `data.signing_not_checked`

**Source:** Collector

Kangal includes this field for non-bundle files and directories.

### `data.signing_status`

**Source:** codesign

Signing classification; only for real bundle directories.

One of `signed-apple` (Apple platform signing leaf that satisfies the Apple
anchor), `signed-third-party` (any other authority chain, e.g. Developer ID),
`signed-invalid` (Apple platform signing leaf with a signature that was
changed after signing), `adhoc`, `unsigned`, or `signing-check-failed`. Strict enum for filtering; a
signal, not a verdict.
`signed-apple` comes from `codesign --verify` and then
`codesign --verify -R=anchor apple`. Kangal runs this check only when the
leaf authority is `Apple Software Signing`, `macOS Software Signing` or
`Software Signing` (exact match). `codesign --display` does not validate the
chain, so a self-signed certificate can have one of these names. A bundle
with such a name and a valid signature that does not satisfy the Apple anchor
is `signed-third-party`. When `codesign --verify` says that the code or the
signature was changed after signing, or that a sealed resource is missing or
not valid, the status is `signed-invalid`. This is a result of the check, not
a failed check, so `signing_failed_count` does not count it. When
`codesign --verify` says that the bundle has no signature, the status is
`unsigned`. Only when the Apple anchor check failed, for example on a timeout,
on `codesign` output that was too long or on a bundle that changed during the
check, is the status `signing-check-failed`. Then `signing_detail` has the
error and the `codesign` output that Kangal read. This failure does not set
`evidence_partial`. See [`data.apple_signature_status`](#dataapple_signature_status-dataapple_signature_diagnostic).
The other statuses are **embedded signature metadata, not integrity
verdicts**: `codesign --display` does not cryptographically verify the
bundle, so a bundle modified after signing still reports the status it was
signed with.
`unsigned` is reported only when the codesign assessment itself said so; an
error joined with a directory-integrity failure stays
`signing-check-failed` with the full `signing_detail`.

### `data.signing_verified`

**Source:** Collector

On every real bundle record. `true` only when Kangal ran the Apple anchor check (`codesign --verify` and `codesign --verify -R=anchor apple`) and the bundle passed it. Then `signing_status` is `signed-apple`. `false` on all other bundle records, including `signed-invalid`, unsigned and failed-inspection results. A `false` value means that the bundle did not pass the Apple anchor check. When `apple_signature_status` is present, the check ran, and that key holds its result (for example `invalid` for a modified signature). When it is absent, the record has only the `codesign --display` metadata, which is not a cryptographic check. See [`data.signing_status`](#datasigning_status).

### `data.apple_signature_status`, `data.apple_signature_diagnostic`

**Source:** `codesign --verify` and `codesign --verify -R=anchor apple` through the shared code-signing service

The result of the Apple anchor check. Kangal runs this check only for a bundle with an Apple platform leaf name. `apple_signature_status` is `apple` (valid signature with the Apple anchor), `non_apple` (valid signature without the Apple anchor), `invalid` (the code or the signature was changed after signing, or a sealed resource is missing or not valid), `unsigned` or `unknown` (the check failed). `apple_signature_diagnostic` is the `codesign` output. It is present only when `codesign` gave output. After a failed check, `signing_detail` has the error and the `codesign` output that Kangal read. Both keys are absent when Kangal did not run the check.

### `data.signing_source`

**Source:** codesign

Command provenance, usually `codesign --display --verbose=4`. Kangal does not include this field when inspection failed before a command ran. It is not a verification result.

### `data.signing_detail`

**Source:** codesign

Kangal includes this field only when the result is not empty.

Present on `signing-check-failed` and on `unsigned` from `codesign --display`: why codesign could not
conclude — or concluded unsigned — including any joined
directory-integrity failure. After a failed Apple anchor check, it also has
the `codesign` output that Kangal read.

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
(status `right_read_errors`). Under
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

On the status record, `note` is the correlation and coverage explanation, for example a failed auth.db snapshot copy or a skipped orphan evaluation. Kangal does not include it when empty.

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

Status only. Source roots examined; each has `path` (string) and `first_party` (boolean).

### `data.dirs_scanned_count`

**Source:** Collection counters

Status only. Directories successfully read.

### `data.dirs_excluded`

**Source:** Collection counters

Status only. Missing directories.

### `data.plugins_count`

**Source:** Collection counters

Status only. Real non-symlink bundle directories.

### `data.entries_emitted`

**Source:** Collection counters

Status only. Plugin records, including anomalies and unreadable entries.

### `data.symlinks_count`

**Source:** Collection counters

Status only. Symlink entries.

### `data.signing_failed_count`

**Source:** Collection counters

Status only. Bundle signing checks that failed. A `signed-invalid` result is not a failed check, so this counter does not count it. Code signing is enrichment, so this counter does not set `partial`. The `plugin` record keeps the error in `signing_detail`.

### `data.entry_read_errors`

**Source:** Collection counters

Status only. Entries whose metadata could not be read. Each one gives an `entry_read` issue.

### `data.mechanisms_count`

**Source:** Collection counters

Status only. Recovered registrations.

### `data.orphans_emitted`

**Source:** Collection counters

Status only. Orphan records.

### `data.rows_skipped`

**Source:** Collection counters

Status only. Rows with scan or conversion failures.

### `data.dangling_rows_count`

**Source:** Collection counters

Status only. Mappings with a missing join side.

### `data.partial_rows_emitted`

**Source:** Collection counters

Status only. `partial_mapping_row` records.

### `data.non_bundle_provider_refs_count`

**Source:** Collection counters

Status only. Known built-in provider references.

### `data.unresolved_mechanisms_count`

**Source:** Collection counters

Status only. References without known bundle attribution. Kangal includes this field when inspection is incomplete.

### `data.correlation_lookup_errors`

**Source:** Collection counters

Status only. Failed bundle lookups. Each one gives a `plugin_lookup` record.

### `data.right_read_errors`

**Source:** Collection counters

Status only. Failed CLI right or rule reads. Each one gives an `unreadable_right` record.

### `data.plugins_present`

**Source:** Collection state

Status only. True if a bundle was seen; false only after full inspection; otherwise null.

### `data.rights_checked`

**Source:** Correlation

Status only. Successfully read labels. Kangal does not include this field when empty.

### `data.unresolved_mechanism_refs`

**Source:** Source diagnostics

Status only. Kangal includes this field when not empty; shapes below.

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

Each `partial_mapping_row` record has the following fields. These mappings have errors. They do not prove orphan registration.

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

### `data.source`

**Source:** Collector

On `collection_error`: the failed source. This is the directory path, `security`, or the auth.db path. On `partial_mapping_row` and `unreadable_mapping_row`: the source database path.

### `data.error`

**Source:** Source operation

`collection_error` only. The stage and the failure message.

### `data.evidence_partial`

**Source:** Collector

`true` on a record whose evidence is not complete. An unreadable `plugin` entry has it. A failed signing check does not set it. A `partial_mapping_row` with values that cannot be decoded has it. Every `unreadable_mapping_row`, `unreadable_right` and `plugin_lookup` record has it. Otherwise Kangal does not include this field.

### `data.scan_error`

**Source:** auth.db

`unreadable_mapping_row` only. The row scan error.

### `data.right` on `unreadable_right`

**Source:** CLI

The right or rule label of a failed security CLI read. The record `source_path` is the same label.

### `data.plugin` on `plugin_lookup`

**Source:** Bundle lookup

The provider label of a failed bundle lookup.

### `data.lookup_error`

**Source:** Bundle lookup

`plugin_lookup` only. The lookup error. `data.path` is the failed lookup path.

### `data.raw_output`

**Source:** CLI

`unreadable_right` only. Failed command output.

### `data.raw_output.base64`

**Source:** CLI bytes

Base64 prefix, up to 64 KiB.

### `data.raw_output.length`

**Source:** CLI bytes

Total observed byte count.

### `data.raw_output.captured_length`

**Source:** CLI bytes

Stored prefix byte count.

### `data.raw_output.truncated`

**Source:** Collector

Stored prefix is shorter than observed output.

### `data.mapping_r_id`

**Source:** Mapping

`partial_mapping_row` only. Decoded right and mechanism IDs; Kangal does not include these fields if conversion fails.

### `data.mapping_m_id`

**Source:** Mapping

`partial_mapping_row` only. Decoded right and mechanism IDs; Kangal does not include these fields if conversion fails.

### `data.raw_values`

**Source:** Selected database values

`partial_mapping_row` only. All nine selected values, before conversion.

### `data.missing`

**Source:** Join

`partial_mapping_row` only. Missing join sides: `right` and/or `mechanism`; Kangal does not include this field when empty.

### `data.field_errors`

**Source:** Conversion

`partial_mapping_row` only. Field diagnostics; Kangal does not include this field when empty.

On `partial_mapping_row`, `right`, `plugin` and `mechanism` are the decoded labels. Kangal does not include a label when its source value is missing or invalid; `mechanism` can be a selected NULL.
`right_created` and `right_modified` are timestamp objects after numeric conversion, otherwise the original-value form. `privileged` is a Boolean after integer conversion and `ord` is an integer after conversion; otherwise both use the original-value form. Kangal does not include `right_created`, `right_modified` or `privileged` for NULL.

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
SecurityAgentPlugins directory cannot be fully enumerated (see `source_errors`,
the `collection_error` records and the unreadable-entry records), or bundle lookups are uncertain (see
`correlation_lookup_errors` and the `plugin_lookup` records), orphan evaluation is skipped
and the reason is
recorded in the status `note` — "presence unknown" must not
become a false deletion signal. Malformed registrations with an empty plugin
label are also emitted as `orphan_reference`; their `note` distinguishes them
from a missing-bundle registration.

The status record distinguishes bundles seen, bundles known to be missing, and bundles whose availability is unknown.
`rights_checked` lists the successfully read rights and
evaluate-mechanisms rules used for correlation. In `full` mode, it lists only those
with at least one mechanism mapping in the snapshot, so a default entry with
no mappings such as `system.login.done` is not listed.
`non_bundle_provider_refs_count` counts decoded builtin provider
mechanisms deliberately excluded from orphan flagging, independently
of directory completeness.
`plugins_count` counts only real non-symlink bundle directories, and
`plugins_present` is `true` when at least one bundle was observed, `false`
only when complete inspection found no bundles, and `null` (unknown) when
no bundle was confirmed but enumeration, metadata reads, or bundle lookups
were incomplete. `entries_emitted` counts all emitted
entry evidence, including bundles, stray files, plain directories,
symlinks, and unreadable entries. An anomaly-only directory therefore does
not claim that plugins are installed. Unreadable entry records still
increment `entries_emitted` and `entry_read_errors`; they never inflate the proven bundle
count or turn unknown presence into a false absence claim.

Each failed CLI read (right or rule) gives one `unreadable_right` record with `right` (the label), `read_error`, and a `raw_output` map.
The map stores a lossless base64 prefix of up to 64 KiB,
original byte `length`, `captured_length`, and an explicit `truncated` flag.
Empty, non-UTF-8, NUL-containing, and malformed plist output remain durable
evidence. Command buffering is independently capped at 1 MiB while stdout
and stderr continue to drain and their observed byte count is retained.
Exceeding that capture bound is a read failure even when the command exits
successfully; incomplete output is not parsed as a complete right. The
64 KiB limit bounds the prefix stored in failure evidence. `plugin_lookup`
records retain the original `plugin`, lookup `path`, and `lookup_error`.

`unreadable_mapping_row` records retain the source path
and the underlying scan error. Both auth.db counters and these records
remain present when the module subsequently uses the CLI fallback.

`partial_mapping_row` records preserve damaged or dangling selected mappings without
claiming that they are proven orphan registrations. Each record includes the
source, available decoded fields, mapping IDs, original `raw_values` (including
explicit NULLs), absent join sides in `missing`, and conversion diagnostics
in `field_errors` when applicable. Binary originals use labeled base64/hex
and byte length; non-finite numbers use an explicitly labeled string form.

When directory enumeration or bundle lookup is incomplete,
`unresolved_mechanisms_count` counts recovered non-provider references whose
bundle attribution could not be established, and `unresolved_mechanism_refs`
retains their full selected details. These are unknown-attribution references,
not deletion evidence; `orphans_emitted` remains zero until absence is supported.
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
    "apple_signature_status": "apple",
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
    "signing_verified": true
  }
}
```

Status record from the same run. `rights_checked` includes the default rules
and the runtime-created `com.apple.familycontrols.loginwindow.override` right,
and omits `system.login.done`, whose default entry has no mechanisms;
`non_bundle_provider_refs_count` counts only `builtin` mechanisms:

```json
{
  "module": "authorization_plugins",
  "category": "system",
  "collection_id": "15e28861-9543-44da-966d-42070dd96661",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-10-08T09:23:28.295075Z",
  "event_time": "2026-10-08T09:23:28.295075Z",
  "event_time_desc": "collection_time (status record)",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "correlation_lookup_errors": 0,
    "coverage_mode": "full",
    "dangling_rows_count": 0,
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
    "dirs_excluded": 0,
    "dirs_scanned_count": 2,
    "entries_emitted": 12,
    "entry_read_errors": 0,
    "evidence_partial_emitted": 0,
    "mechanisms_count": 63,
    "non_bundle_provider_refs_count": 32,
    "orphans_emitted": 0,
    "partial": false,
    "partial_rows_emitted": 0,
    "plugins_count": 12,
    "plugins_present": true,
    "record_kind": "collection_status",
    "records_emitted": 12,
    "right_read_errors": 0,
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
    "rows_skipped": 0,
    "signing_failed_count": 0,
    "source_issue_count": 0,
    "symlinks_count": 0,
    "termination": "completed"
  }
}
```

## References

[^1]: [theevilbit, "Beyond the good ol' LaunchAgents – 28 – Authorization Plugins"](https://theevilbit.github.io/beyond/beyond_0028/) — install location, mechanism registration format, `authorizationhosthelper` hardening on modern macOS.
[^2]: [Chris Ross (SpecterOps), "Persistent Credential Theft with Authorization Plugins"](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65) — abuse case, plugin structure, what registration does and does not prove.
[^3]: [osquery, `authorizations.mm`](https://github.com/osquery/osquery/blob/master/osquery/tables/system/darwin/authorizations.mm) — enumerates the keys of both the `rights` and `rules` dictionaries of the static `authorization.plist` and calls `AuthorizationRightGet` on each; the limits of that default baseline.

- [Apple, `codesign(1)` man page](https://www.unix.com/man-page/osx/1/codesign/) — signing verification fields (`Authority=`, `Identifier=`, `TeamIdentifier=`).
- [Objective-See, KnockKnock](https://objective-see.com/products/knockknock.html) — comparable authorization-plugin persistence scan used as a cross-check.
