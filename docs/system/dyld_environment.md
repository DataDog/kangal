# DYLD Environment

**Category**: System<br>
**Evidence type**: launchd plist + app `Info.plist` + shell startup files + `launchctl` environment + filesystem + codesign/notarization<br>
**Default paths**: launchd plist paths from [Launch Items](launch_items.md), app bundles under `/Applications`, `/System/Applications`, `/System/Library/CoreServices`, and `~/Applications`, shell startup files from [Shell Startup Files](shell_startup_files.md), live `launchctl getenv` values for known DYLD insertion/search-path variables in the current bootstrap and discovered per-user `gui/<uid>` bootstraps<br>
**Source code**: `internal/modules/system/dyld_environment.go`<br>
**Last updated**: 2026-11-09

## Description

### Evidence context

DYLD variables can change dynamic loader behaviour.[^dyld] Configured library paths do not prove injection; SIP and Hardened Runtime can restrict their effect.[^sip][^runtime]

### What Kangal collects

Kangal collects DYLD values from launchd plists, app plists, shell assignments and current bootstrap environments. It enriches only insertion-library paths. Fixed app roots and known live lookup keys limit this search.

## Record kinds

### `dyld_variable`

One DYLD variable from a source file or a live `launchctl` lookup. File records keep the source dictionary or matched shell assignment.

### `status`

One summary with `source_type: collection_status`, if collection reaches the final callback. Cancellation, shared-service acquisition failure, or an output error can prevent it.

### `collection_error`

A home-discovery source failed. Kangal emits one record for each failed source: `dscl` (the directory service) or `/Users` (the listing of `/Users`). The record has `record_kind`, `source` and `error`. A `dscl` record also has `kind`, and a `/Users` record also has `path`. Collection continues with the homes that the other sources give.

### `plist_error`

For a failed plist, Kangal sends a separate error record when it keeps more than 64 KiB.
This record keeps the `path`, `error`, and `raw_*` fields described below.
`evidence_partial` is `true`. The event time comes from the file metadata.
The status entry keeps the same `evidence_id` and integrity fields, without `raw_base64`.
Kangal sends the bytes immediately instead of holding them until collection ends.
Large error records use [linked chunk events](../ARCHITECTURE.md#large-output-records).

## Data formatting

- **DYLD variables:** one `record_kind: dyld_variable` record per discovered `DYLD_*` variable in file-backed carriers. Live `launchctl_environment` records require a successful lookup with a non-empty value. Lookups use the known insertion/search-path list in each available bootstrap scope.
- **Status:** one `record_kind: status`, `source_type: collection_status` record contains scan counters and errors when collection reaches that stage.
- **Paths:** known path-list variables are split on `:`. Each parsed element records the raw segment, resolved path when possible, and a `resolution_error` when it cannot be resolved at rest. Empty path-list segments are preserved with `resolution_error: empty path`.
- **Dylib enrichment:** only `DYLD_INSERT_LIBRARIES` paths are enriched with file metadata, SHA-1, `signing`, and `notarization`.
- **Anomaly flagging:** inserted dylibs are marked anomalous when they are missing, unresolved, unsigned, confirmed as not notarized, directories, or cannot be statted/checksummed. An observation failure can produce false signing and notarisation values and both related anomaly flags. These values do not prove the assessments ran. Any emitted DYLD key with an explicitly empty value is marked with `empty_value`.

Forensic considerations and limitations:

- The app scan is intentionally bounded to common app roots. It does not perform a full-filesystem search for arbitrary `Info.plist` files.
- Shell parsing covers direct assignments such as `export DYLD_INSERT_LIBRARIES=...` and `launchctl setenv DYLD_LIBRARY_PATH ...`. Complex shell expansion, command substitution, and runtime-only values are surfaced as unresolved paths rather than executed.
- `launchctl getenv` records current live bootstrap state, not necessarily a persisted artifact. The collector checks the current bootstrap and discovered `gui/<uid>` bootstraps; inactive GUI bootstraps are counted in status and skipped.
- SIP removes DYLD variables from protected process launches.[^sip] Hardened Runtime can restrict library loading.[^runtime] Configured values do not prove successful injection.

Kangal reads only regular plist files and follows symlinks that point to regular files. It keeps at most 8 MiB for each read. A device, FIFO or larger plist causes a `file_errors` entry. Kangal does not parse a plist above the limit. It keeps the prefix bytes, the file size from `Fstat`, and a prefix hash. Large output records use [linked chunk events](../ARCHITECTURE.md#large-output-records).

## Field reference

### `event_time`

**Source:** Source DYLD carrier or Kangal derivation

Source birth time, else modification time. Live, status and `collection_error` records use collection time. RFC3339Nano UTC.

### `event_time_desc`

**Source:** Source DYLD carrier or Kangal derivation

Timestamp description from the source, or launchctl environment at collection time, or dyld environment collection status at collection time. A `collection_error` record has `collection status at collection time`.

### `username`

**Source:** Directory service, or file ownership for a file outside a home

For a source in a home, the directory-service account name of the home. It is empty for a home that only the file system gives.

One exception is the home of the user that runs Kangal. That home keeps the account name from the
account database (`user.Current`), also when `dscl` failed or Kangal cannot list `/Users`. When the
`/Users` listing gives the same home without a name, the named fallback entry gives the name.

For a file outside any home, the file owner (`data.file.owner_user`). A live `gui/<uid>` record has the account name of its home, or is empty. For the
user that runs Kangal, that name can also come from the account database (see
`username` above). Empty on `current_bootstrap`, status and `collection_error` records.

### `data.record_kind`

**Source:** Source DYLD carrier or Kangal derivation

`dyld_variable`, `status`, `collection_error` or `plist_error`.

**status conditions**

Zero variables with `file_errors` does not prove full coverage.[^implementation]

### `data.source_type`

**Source:** Source DYLD carrier or Kangal derivation

launchd_environment, app_lsenvironment, shell_startup_file, launchctl_environment, or collection_status.

### `data.variable`

**Source:** Source DYLD carrier or Kangal derivation

Source DYLD key; variable records only.

### `data.value`

**Source:** Source DYLD carrier or Kangal derivation

String form for interpretation and path parsing; variable records only.

### `data.value_type`

**Source:** Source DYLD carrier or Kangal derivation

Decoded Go type of the source value; variable records only.

### `data.value_raw`

**Source:** Source DYLD carrier or Kangal derivation

Original non-null value when it is not a string, or when its string differs after normalisation or removal of quotes. Otherwise Kangal does not include this field.

### `data.path_role`

**Source:** Source DYLD carrier or Kangal derivation

inserted_library, library_search_path, framework_search_path, fallback_library_search_path, fallback_framework_search_path, versioned_library_search_path, versioned_framework_search_path, or non_path_dyld_variable.

### `data.path_separator`

**Source:** Source DYLD carrier or Kangal derivation

Colon; only for path-list variables.

### `data.parsed_paths`

**Source:** Source DYLD carrier or Kangal derivation

Only for a path-list variable with parsed elements.

### `data.parsed_paths[].raw`

**Source:** Source DYLD carrier or Kangal derivation

Source path segment after whitespace removal; Kangal always includes this field in each element.

### `data.parsed_paths[].path`

**Source:** Source DYLD carrier or Kangal derivation

Resolved or partly resolved path; only when non-empty.

### `data.parsed_paths[].resolution_error`

**Source:** Source DYLD carrier or Kangal derivation

Reason path resolution failed; only when non-empty.

### `data.file`

**Source:** Source DYLD carrier or Kangal derivation

Source file metadata when available. Kangal does not include this field for live values.

The same fields apply under `data.file`, `data.dylibs[].file`, and `data.file_errors[].file` when Kangal includes those containers.

### `data.carrier`

**Source:** Source DYLD carrier or Kangal derivation

Source context when available; fields depend on source type.

### `data.environment_variables`

**Source:** Source DYLD carrier or Kangal derivation

Full launchd EnvironmentVariables or app LSEnvironment dictionary. Kangal keeps all source keys and decoded value types, including non-DYLD keys.

### `data.assignment`

**Source:** Source DYLD carrier or Kangal derivation

Matched shell assignment or launchctl setenv directive; only when non-empty.

### `data.anomalous`

**Source:** Source DYLD carrier or Kangal derivation

Variable record flag. Empty values and dylib errors can make it true.

### `data.anomaly_reasons`

**Source:** Source DYLD carrier or Kangal derivation

Only when non-empty. Reasons can include empty_value, dylib_path_unresolved, dylib_missing, dylib_stat_error, dylib_is_directory, dylib_non_regular, dylib_checksum_error, dylib_unsigned, and dylib_not_notarized.

### `data.dylibs`

**Source:** Source DYLD carrier or Kangal derivation

Unique resolved inserted-library paths, only when at least one receives enrichment.

### `data.dylib_enrichment_truncated`

**Source:** Source DYLD carrier or Kangal derivation

Only true when the per-variable enrichment limit skips paths.

### `data.dylib_enrichment_skipped_count`

**Source:** Source DYLD carrier or Kangal derivation

Skipped unique paths; only when positive.

### `data.file.path`

**Source:** Source DYLD carrier or Kangal derivation

Filesystem path.

### `data.file.mode`

**Source:** Source DYLD carrier or Kangal derivation

File permission bits in octal.

### `data.file.size`

**Source:** Source DYLD carrier or Kangal derivation

File size in bytes.

### `data.file.uid`

**Source:** Source DYLD carrier or Kangal derivation

Owner user ID.

### `data.file.gid`

**Source:** Source DYLD carrier or Kangal derivation

Owner group ID.

### `data.file.owner_user`

**Source:** Source DYLD carrier or Kangal derivation

Owner name; empty if name lookup fails.

### `data.file.owner_group`

**Source:** Source DYLD carrier or Kangal derivation

Group name; empty if name lookup fails.

### `data.file.hostname`

**Source:** Source DYLD carrier or Kangal derivation

Host name at collection.

### `data.file.mod_time`

**Source:** Source DYLD carrier or Kangal derivation

Filesystem modification time, RFC3339Nano UTC.

### `data.file.birth_time`

**Source:** Source DYLD carrier or Kangal derivation

Filesystem creation time, only when available.

### `data.file.symlink_target`

**Source:** Source DYLD carrier or Kangal derivation

Link text, only when available.

### `data.dylibs[].path`

**Source:** Source DYLD carrier or Kangal derivation

Parsed path; Kangal always includes this field.

### `data.dylibs[].canonical_path`

**Source:** Source DYLD carrier or Kangal derivation

Canonical path, only when different from path.

### `data.dylibs[].file`

**Source:** Source DYLD carrier or Kangal derivation

Filesystem metadata, only after a successful stat of a regular file.

### `data.dylibs[].sha1`

**Source:** Source DYLD carrier or Kangal derivation

SHA-1, only after a successful digest.

### `data.dylibs[].stat_error`

**Source:** Source DYLD carrier or Kangal derivation

Failed stat or non-regular file. Such an entry has no signing or notarization object.

### `data.dylibs[].checksum_error`

**Source:** Source DYLD carrier or Kangal derivation

Observation or digest error; only on failure.

### `data.dylibs[].signing`

**Source:** Source DYLD carrier or Kangal derivation

Code-signing result.

### `data.dylibs[].signing.signed`

**Source:** Source DYLD carrier or Kangal derivation

Code-signing result, or false if the check could not run.

### `data.dylibs[].signing.authorities`

**Source:** Source DYLD carrier or Kangal derivation

Certificate authorities; only when non-empty.

### `data.dylibs[].signing.identifier`

**Source:** Source DYLD carrier or Kangal derivation

Code identifier; only when non-empty.

### `data.dylibs[].signing.team_id`

**Source:** Source DYLD carrier or Kangal derivation

Developer team ID; only when non-empty.

### `data.dylibs[].signing.source`

**Source:** Source DYLD carrier or Kangal derivation

Check command; only when non-empty.

### `data.dylibs[].signing.error`

**Source:** Source DYLD carrier or Kangal derivation

Check error; only when non-empty.

### `data.dylibs[].notarization`

**Source:** Source DYLD carrier or Kangal derivation

Notarisation result.

### `data.dylibs[].notarization.notarized`

**Source:** Source DYLD carrier or Kangal derivation

Kangal includes this field for an empty assessment status, notarized, or not_notarized. Read the errors before use.

### `data.dylibs[].notarization.assessment_status`

**Source:** Source DYLD carrier or Kangal derivation

Only when non-empty: notarized, not_notarized, unsupported_target, assessment_error, or indeterminate.

### `data.dylibs[].notarization.assessment_target`

**Source:** Source DYLD carrier or Kangal derivation

Path assessed; can be a containing bundle. Only when non-empty.

### `data.dylibs[].notarization.source`

**Source:** Source DYLD carrier or Kangal derivation

Check command; only when non-empty.

### `data.dylibs[].notarization.error`

**Source:** Source DYLD carrier or Kangal derivation

Assessment error; only when non-empty.

### `data.carrier.launchd_label`

**Source:** Source DYLD carrier or Kangal derivation

Launchd label; launchd source only.

### `data.carrier.launchd_type`

**Source:** Source DYLD carrier or Kangal derivation

agent or daemon; launchd source only.

### `data.carrier.domain`

**Source:** Source DYLD carrier or Kangal derivation

Launchd target domain; launchd source only.

### `data.carrier.bundle_path`

**Source:** Source DYLD carrier or Kangal derivation

Application bundle path; app source only.

### `data.carrier.bundle_id`

**Source:** Source DYLD carrier or Kangal derivation

CFBundleIdentifier string form; app source only.

### `data.carrier.bundle_name`

**Source:** Source DYLD carrier or Kangal derivation

CFBundleName string form; app source only.

### `data.carrier.bundle_executable`

**Source:** Source DYLD carrier or Kangal derivation

CFBundleExecutable string form; app source only.

### `data.carrier.scope`

**Source:** Source DYLD carrier or Kangal derivation

Shell scope or current_bootstrap/gui/<uid> for live values. Copied shell values can be null when missing.

### `data.carrier.load_phase`

**Source:** Source DYLD carrier or Kangal derivation

Copied shell load phase; null when missing.

### `data.carrier.shell_family`

**Source:** Source DYLD carrier or Kangal derivation

Copied shell family; null when missing.

### `data.carrier.home`

**Source:** Source DYLD carrier or Kangal derivation

Copied shell home; null when missing. Live carrier includes only a non-empty home.

### `data.carrier.home_user`

**Source:** Source DYLD carrier or Kangal derivation

Copied shell `home_user`: the directory-service account name of the home. Null when missing, for example for a home that only the file system gives. One exception is the home of the user that runs Kangal. When neither `dscl` nor the `/Users` listing gives that home, the copied `home_user` has the account name from the account database. Live carrier: the directory-service account name of the `gui/<uid>` home, only when non-empty. Kangal does not use the file owner.

### `data.carrier.uid`

**Source:** Source DYLD carrier or Kangal derivation

Live GUI user ID, only when non-zero.

### `data.carrier.source_type`

**Source:** Source DYLD carrier or Kangal derivation

Shell source type; only when supplied.

### `data.carrier.referenced_by`

**Source:** Source DYLD carrier or Kangal derivation

Parent shell file, only when supplied.

### `data.carrier.reference_kind`

**Source:** Source DYLD carrier or Kangal derivation

Shell reference kind, only when supplied.

### `data.carrier.reference_directive`

**Source:** Source DYLD carrier or Kangal derivation

Shell reference text, only when supplied.

### `data.carrier.ref_depth`

**Source:** Source DYLD carrier or Kangal derivation

Shell reference depth, only when supplied.

### `data.carrier.source_content_truncated`

**Source:** Source DYLD carrier or Kangal derivation

True only when Kangal might not have all source content.

### `data.source_types`

**Source:** Source DYLD carrier or Kangal derivation

The four inspected source types.

### `data.variables_matched`

**Source:** Source DYLD carrier or Kangal derivation

Known path-list variables. Other file-backed DYLD keys can also produce records.

### `data.launchctl_variables`

**Source:** Source DYLD carrier or Kangal derivation

Variables selected for live lookup.

### `data.launchctl_scopes`

**Source:** Source DYLD carrier or Kangal derivation

Selected bootstrap names.

### `data.app_roots`

**Source:** Source DYLD carrier or Kangal derivation

Selected application roots.

### `data.launchd_dirs_scanned`

**Source:** Source DYLD carrier or Kangal derivation

Launchd directories read.

### `data.launchd_dirs_absent`

**Source:** Source DYLD carrier or Kangal derivation

Missing launchd directories.

### `data.launchd_plists_checked`

**Source:** Source DYLD carrier or Kangal derivation

Launchd plists inspected.

### `data.app_roots_scanned`

**Source:** Source DYLD carrier or Kangal derivation

Application roots read.

### `data.app_roots_absent`

**Source:** Source DYLD carrier or Kangal derivation

Missing application roots.

### `data.app_bundles_checked`

**Source:** Source DYLD carrier or Kangal derivation

Application bundles inspected.

### `data.app_info_plists_checked`

**Source:** Source DYLD carrier or Kangal derivation

Info.plist files inspected.

### `data.shell_files_checked`

**Source:** Source DYLD carrier or Kangal derivation

Shell files with available content.

### `data.launchctl_variables_checked`

**Source:** Source DYLD carrier or Kangal derivation

Number of selected live variable names, independent of scope count or lookup success.

### `data.launchctl_scopes_checked`

**Source:** Source DYLD carrier or Kangal derivation

Live scopes inspected.

### `data.launchctl_getenv_calls`

**Source:** Source DYLD carrier or Kangal derivation

Live getenv calls.

### `data.launchctl_gui_scopes_unavailable`

**Source:** Source DYLD carrier or Kangal derivation

GUI scopes unavailable at collection.

### `data.dyld_variables_found`

**Source:** Source DYLD carrier or Kangal derivation

Variable records prepared.

### `data.dylibs_enriched`

**Source:** Source DYLD carrier or Kangal derivation

Dylib entries prepared.

### `data.dylib_enrichments_skipped`

**Source:** Source DYLD carrier or Kangal derivation

Paths skipped by the enrichment limit.

### `data.checksum_errors`

**Source:** Kangal derivation — SHA-1 service

Status only. Number of inserted-library hash attempts that failed during file observation or hashing.
A value above zero sets `partial` to `true`. Each affected library keeps its `checksum_error`.

### `data.malformed_environment_blocks`

**Source:** Source DYLD carrier or Kangal derivation

Source environment blocks that were not dictionaries.

### `data.uses_shell_startup_collection`

**Source:** Source DYLD carrier or Kangal derivation

Always true. The shared shell startup collector supplies shell records.

### `data.shell_startup_status`

**Source:** Source DYLD carrier or Kangal derivation

Full copied shell collector status, only when received. See the [shell status inventory](shell_startup_files.md#field-reference). This copy does not report home discovery, so it does not include `accounts_skipped`, `homes_skipped`, `source_issues` or `source_errors`. The fields that follow give home discovery for this module.

### `data.source`

**Source:** Kangal derivation — home discovery

The failed source: `dscl` or `/Users`. Included only on `collection_error` records.

### `data.error`

**Source:** Kangal derivation — home discovery

The failure text of the failed source. For a `dscl` failure, it can include a preview of the `dscl` standard error. Included only on `collection_error` records.

The preview keeps at most 512 bytes. Valid UTF-8 text follows `stderr:` in quotes. Other bytes follow `stderr_base64:` as base64. A cut preview ends with `[truncated after 512 bytes]`.

### `data.kind`

**Source:** Kangal derivation — home discovery

How `dscl` failed: `exec` (the command failed), `deadline` (the command did not finish in time) or `decode` (Kangal cannot decode the output). Included only on `collection_error` records for `dscl`.

### `data.path`

**Source:** Kangal derivation — home discovery

The path `/Users`. Included only on `collection_error` records for `/Users`.

### `data.source_errors`

**Source:** Kangal derivation — home discovery

Status only. Included only when a home-discovery source fails. The map has one key for each failed source, `dscl` or `/Users`, and its value gives the failure. Kangal also emits a `collection_error` record for each failed source. Collection continues with the homes that the other sources give. If the `/Users` listing fails after it returned some entries, Kangal also keeps the homes in those entries.

### `data.partial`

**Source:** Kangal derivation

Status only. Always included. `true` when the run surfaced a failure. These failures set it:

- `source_errors` is not empty.
- `source_issues` has a kind that sets `partial`.
- `file_errors` is not empty.
- `dylib_enrichments_skipped` is more than zero. A record with `dylib_enrichment_truncated: true` shows the skipped paths.
- `checksum_errors` is more than zero.
- `shell_startup_status` has `partial: true`.

Otherwise `false`.

### `data.accounts_skipped`

**Source:** Kangal derivation — home discovery

Status only. Included when home discovery ran. Count of directory-service accounts and home values that give no home. The causes are no home value, `/var/empty`, a relative path, or a path that does not exist. The home of the user that runs Kangal also counts when the account database gives an empty or relative home.

### `data.homes_skipped`

**Source:** Kangal derivation — home discovery

Status only. Included when home discovery ran. Count of `/Users` entries that are not homes: `/Users/Shared` and entries that are neither directories nor symlinks.

### `data.source_issues`

**Source:** Kangal derivation — home discovery

Status only. Not included when empty. List of home-discovery issues. Each issue has `kind`, `path` and `error`. `error` gives only failure text. A `shared_home` issue also has `account`.

`shared_home` and `home_without_account` do not set `partial`. The other kinds set `partial`, because Kangal did not read one or more homes.

See [Home discovery](../ARCHITECTURE.md#home-discovery) for the common issue kinds.

A failure to list `/Users` is not a `source_issues` entry. It is a failed source in `source_errors`.

The list keeps at most 256 issues. Kangal uses all issues for the counters and `partial`, including issues after the first 256.

### `data.source_issues_truncated`

**Source:** Kangal derivation — home discovery

Status only. Kangal sets this flag to `true` when the limit prevents it from adding an issue to `source_issues`.
This flag alone does not set `partial`.

### `data.file_errors`

**Source:** Source DYLD carrier or Kangal derivation

Source failures; only when non-empty.

### `data.file_errors[].path`

**Source:** Source DYLD carrier or Kangal derivation

Source path or live scope identifier; Kangal always includes this field.

### `data.file_errors[].error`

**Source:** Source DYLD carrier or Kangal derivation

Failure description; Kangal always includes this field.

### `data.file_errors[].raw_sha1`

**Source:** Source DYLD carrier or Kangal derivation

SHA-1 of full non-empty malformed plist bytes, when available.

### `data.file_errors[].raw_size`

**Source:** Source DYLD carrier or Kangal derivation

Full malformed plist byte count, when available.

### `data.file_errors[].raw_base64`

**Source:** Source DYLD carrier or Kangal derivation

All malformed plist bytes read, up to 8 MiB. Larger JSON records use [linked chunk events](../ARCHITECTURE.md#large-output-records).

### `data.file_errors[].raw_truncated`

**Source:** Bounded plist read

`true` when Kangal kept only a prefix. Kangal does not parse those bytes.

### `data.file_errors[].raw_prefix_sha1`

**Source:** Prefix bytes that Kangal kept

SHA-1 of the prefix that Kangal kept. This is not a hash of the full file.
`raw_sha1` is absent for a partial read.

### `data.file_errors[].raw_original_length`

**Source:** `Fstat` for a partial read, or the full byte count for a finished read

File size in bytes. A concurrent change can make the initial `Fstat` size stale.

### `data.file_errors[].evidence_partial`

**Source:** Plist read or parse error

`true` when Kangal cannot read or parse the full plist.

### `data.file_errors[].environment_variables_raw`

**Source:** Source DYLD carrier or Kangal derivation

Malformed non-null launchd environment block, when available.

### `data.file_errors[].ls_environment_raw`

**Source:** Source DYLD carrier or Kangal derivation

Malformed non-null app environment block, when available.

### `data.file_errors[].source_type`

**Source:** Source DYLD carrier or Kangal derivation

Shell source identifier, when supplied.

### `data.file_errors[].shell_source_type`

**Source:** Source DYLD carrier or Kangal derivation

Copied shell source type, when supplied.

### `data.file_errors[].shell_record_kind`

**Source:** Source DYLD carrier or Kangal derivation

Copied shell record kind, when supplied.

### `data.file_errors[].file`

**Source:** Source DYLD carrier or Kangal derivation

Copied shell metadata, when supplied; see file metadata above.

### `data.file_errors[].read_error`

**Source:** Source DYLD carrier or Kangal derivation

Copied shell read failure, when supplied.

### `data.file_errors[].integrity_issues`

**Source:** Source DYLD carrier or Kangal derivation

Copied shell integrity signals, when supplied.

### `data.file_errors[].content_truncated`

**Source:** Source DYLD carrier or Kangal derivation

Copied shell truncation flag, when supplied.

### `data.file_errors[].shell_scope`

**Source:** Source DYLD carrier or Kangal derivation

Copied shell scope, when supplied.

### `data.file_errors[].shell_load_phase`

**Source:** Source DYLD carrier or Kangal derivation

Copied shell load phase, when supplied.

### `data.file_errors[].shell_family`

**Source:** Source DYLD carrier or Kangal derivation

Copied shell family, when supplied.

### `data.file_errors[].referenced_by`

**Source:** Source DYLD carrier or Kangal derivation

Copied parent shell file, when supplied.

### `data.file_errors[].reference_kind`

**Source:** Source DYLD carrier or Kangal derivation

Copied reference kind, when supplied.

### `data.file_errors[].reference_directive`

**Source:** Source DYLD carrier or Kangal derivation

Copied shell directive, when supplied.

### `data.file_errors[].ref_depth`

**Source:** Source DYLD carrier or Kangal derivation

Copied reference depth, when supplied.

### `data`

**Source:** Module output

These fields use full JSON paths. Fields apply only to the stated record or parent object.[^implementation]

If file observation fails, signing and notarisation checks do not run. Both objects contain `false` and an error; notarisation has no `assessment_status`. The record can also have `dylib_unsigned` and `dylib_not_notarized`. Read `checksum_error` and both assessment errors before you interpret these values. A digest failure after successful observation lets both checks run. An assessment can use the containing bundle as `assessment_target`.[^implementation]

All counters below occur on status records, including zero values.

### `data.dylibs[].file.path`

**Source:** Source DYLD carrier or Kangal derivation

Filesystem path.

### `data.file_errors[].file.path`

**Source:** Source DYLD carrier or Kangal derivation

Filesystem path.

### `data.dylibs[].file.mode`

**Source:** Source DYLD carrier or Kangal derivation

File permission bits in octal.

### `data.file_errors[].file.mode`

**Source:** Source DYLD carrier or Kangal derivation

File permission bits in octal.

### `data.dylibs[].file.size`

**Source:** Source DYLD carrier or Kangal derivation

File size in bytes.

### `data.file_errors[].file.size`

**Source:** Source DYLD carrier or Kangal derivation

File size in bytes.

### `data.dylibs[].file.uid`

**Source:** Source DYLD carrier or Kangal derivation

Owner user ID.

### `data.file_errors[].file.uid`

**Source:** Source DYLD carrier or Kangal derivation

Owner user ID.

### `data.dylibs[].file.gid`

**Source:** Source DYLD carrier or Kangal derivation

Owner group ID.

### `data.file_errors[].file.gid`

**Source:** Source DYLD carrier or Kangal derivation

Owner group ID.

### `data.dylibs[].file.owner_user`

**Source:** Source DYLD carrier or Kangal derivation

Owner name; empty if name lookup fails.

### `data.file_errors[].file.owner_user`

**Source:** Source DYLD carrier or Kangal derivation

Owner name; empty if name lookup fails.

### `data.dylibs[].file.owner_group`

**Source:** Source DYLD carrier or Kangal derivation

Group name; empty if name lookup fails.

### `data.file_errors[].file.owner_group`

**Source:** Source DYLD carrier or Kangal derivation

Group name; empty if name lookup fails.

### `data.dylibs[].file.hostname`

**Source:** Source DYLD carrier or Kangal derivation

Host name at collection.

### `data.file_errors[].file.hostname`

**Source:** Source DYLD carrier or Kangal derivation

Host name at collection.

### `data.dylibs[].file.mod_time`

**Source:** Source DYLD carrier or Kangal derivation

Filesystem modification time, RFC3339Nano UTC.

### `data.file_errors[].file.mod_time`

**Source:** Source DYLD carrier or Kangal derivation

Filesystem modification time, RFC3339Nano UTC.

### `data.dylibs[].file.birth_time`

**Source:** Source DYLD carrier or Kangal derivation

Filesystem creation time, only when available.

### `data.file_errors[].file.birth_time`

**Source:** Source DYLD carrier or Kangal derivation

Filesystem creation time, only when available.

### `data.dylibs[].file.symlink_target`

**Source:** Source DYLD carrier or Kangal derivation

Link text, only when available.

### `data.file_errors[].file.symlink_target`

**Source:** Source DYLD carrier or Kangal derivation

Link text, only when available.

### `data.evidence_id`

**Source:** Plist error record

Unique ID for a large plist error record. The status entry uses the same ID.
After transport reassembly, use this ID to join the input records.

### `data.file_errors[].evidence_id`

**Source:** Plist error record

Unique ID that links a large plist error record to its status entry.
After transport reassembly, use this ID to join the input records.

### `data.plist_error_records`

**Source:** Successful plist error callbacks

Number of separate plist error records sent to the output callback.
Transport chunks do not increase this count.

## Retention period

File-backed DYLD carriers persist until the source plist, application bundle, or shell startup file is removed or edited. `launchctl getenv` values are live state and generally last only for the relevant bootstrap/session lifetime unless re-established by a persisted carrier.

## Example output

This example shows selected fields. Live-test notes for this example are not available. The record identifier and source file metadata are not shown.

```json
{
  "module": "dyld_environment",
  "category": "system",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-06-24T11:20:15.100000Z",
  "event_time": "2026-06-20T08:14:01Z",
  "event_time_desc": "file creation time",
  "source_path": "/Users/john.doe/Library/LaunchAgents/com.example.agent.plist",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "dyld_variable",
    "source_type": "launchd_environment",
    "variable": "DYLD_INSERT_LIBRARIES",
    "value": "/Users/john.doe/Library/Application Support/.cache/payload.dylib",
    "value_type": "string",
    "path_role": "inserted_library",
    "path_separator": ":",
    "parsed_paths": [
      {
        "raw": "/Users/john.doe/Library/Application Support/.cache/payload.dylib",
        "path": "/Users/john.doe/Library/Application Support/.cache/payload.dylib"
      }
    ],
    "dylibs": [
      {
        "path": "/Users/john.doe/Library/Application Support/.cache/payload.dylib",
        "sha1": "1f8ac10f23c5b5bc1167bda84b833e5c057a77d2",
        "file": {
          "path": "/Users/john.doe/Library/Application Support/.cache/payload.dylib",
          "mode": "0755",
          "size": 18432,
          "mod_time": "2026-06-20T08:14:01Z",
          "uid": 501,
          "gid": 20,
          "owner_user": "john.doe",
          "owner_group": "staff",
          "hostname": "john-mac"
        },
        "signing": {
          "signed": false,
          "source": "codesign --display --verbose=4",
          "error": "exit status 1: code object is not signed at all"
        },
        "notarization": {
          "assessment_status": "unsupported_target",
          "assessment_target": "/Users/john.doe/Library/Application Support/.cache/payload.dylib",
          "error": "exit status 3: rejected (the code is valid but does not seem to be an app)"
        }
      }
    ],
    "anomalous": true,
    "anomaly_reasons": [
      "dylib_unsigned"
    ],
    "carrier": {
      "launchd_label": "com.example.agent",
      "launchd_type": "agent",
      "domain": "gui/501"
    },
    "environment_variables": {
      "DYLD_INSERT_LIBRARIES": "/Users/john.doe/Library/Application Support/.cache/payload.dylib"
    }
  }
}
```

## References

[^dyld]: [Apple, dyld manual](https://github.com/apple-oss-distributions/dyld/blob/main/doc/man/man1/dyld.1).
[^sip]: [Apple, System Integrity Protection runtime protections](https://developer.apple.com/library/archive/documentation/Security/Conceptual/System_Integrity_Protection_Guide/RuntimeProtections/RuntimeProtections.html).
[^runtime]: [Apple, Hardened Runtime](https://developer.apple.com/documentation/security/hardened-runtime).
[^implementation]: [Kangal DYLD implementation](https://github.com/DataDog/kangal/blob/main/internal/modules/system/dyld_environment.go) and [enrichment helpers](https://github.com/DataDog/kangal/blob/main/internal/modules/system/enrichment.go).
