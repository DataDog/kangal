# DYLD Environment

**Category**: System<br>
**Evidence type**: launchd plist + app `Info.plist` + shell startup files + `launchctl` environment + filesystem + codesign/notarization<br>
**Default paths**: launchd plist paths from [Launch Items](launch_items.md). App bundles under `/Applications`, `/System/Applications`, `/System/Library/CoreServices` and `~/Applications`. Shell startup files from [Shell Startup Files](shell_startup_files.md). Live `launchctl getenv` values for known DYLD variables, in the current bootstrap and in each discovered `gui/<uid>` bootstrap<br>
**Source code**: `internal/modules/system/dyld_environment.go`<br>
**Last updated**: 2026-11-25

## Description

### Evidence context

DYLD variables can change dynamic loader behaviour.[^dyld] Configured library paths do not prove injection; SIP and Hardened Runtime can restrict their effect.[^sip][^runtime]

### What Kangal collects

Kangal collects DYLD values from launchd plists, app plists, shell assignments and current bootstrap environments. It enriches only insertion-library paths. Fixed app roots and known live lookup keys limit this search.

## Record kinds

### `dyld_variable`

One DYLD variable from a source file or a live `launchctl` lookup. File records keep the source dictionary or matched shell assignment.

### `collection_error`

A whole source that Kangal could not inspect. The record has the standard shape of the [status record section](../output/status-record.md): `source`, `error` and an optional `path`. There are four types:

- A home-discovery source failed: `dscl` (the directory service) or `/Users` (the listing of `/Users`). Collection continues with the homes that the other sources give.
- A source path failed. `source` and `path` are the path. The path is one of these:
    - A launchd directory, an app root or a path in the app walk.
    - A launchd plist or an app `Info.plist` that gives no bytes.
    - A shell startup file whose content this module cannot inspect.
- A live `launchctl getenv` lookup failed. `source` is `launchctl`. The error text starts with the command, for example `launchctl gui/501 getenv DYLD_INSERT_LIBRARIES: …`.
- The nested shell startup scan emitted a `collection_error` record. Kangal emits it again as a record of this module, with the same `source`, `path`, `error`, `username` and other fields. Examples are `home_user` and `unchecked_files` of a home that is not searchable.

The record of a shell startup file that this module cannot inspect has `source_type: shell_startup_file` and the account of the file as `username`. It also has the labels of the nested file record, when the nested record has them:

- `shell_source_type`, `shell_record_kind`, `shell_scope`, `shell_load_phase` and `shell_family`.
- `home`, `home_user`, `file`, `read_error`, `integrity_issues` and `content_truncated`.
- For a referenced file: `referenced_by`, `reference_kind`, `reference_directive` and `ref_depth`.

A shell startup file that is a symbolic link or not a regular file is not a failed source. The nested scan does not read these files by design, and its record is complete. The nested scan collects the target of a link as a referenced file. The status counts these files in `shell_symlinks_count` and `shell_non_regular_files_count`.

The error text starts with the stage. See [`data.error`](#dataerror). Each failure also has an entry in the status `source_errors`.

### `skipped_path`

One path that a limit leaves out of the DYLD check, fully or in part. The record has `source_type`, `path`, `skip_reason` and `evidence_partial: true`, so the status is `partial`. There are three types:

- An app path deeper than the walk limit (`source_type: app_lsenvironment`). Kangal does not inspect it. The record has `home` and `home_user` for an app root in a home.
- A shell startup file with capped content (`source_type: shell_startup_file`). Kangal checks only the captured prefix, so DYLD assignments after the cap can be missed.
- A shell startup path that the nested shell startup scan did not collect because of a limit (`source_type: shell_startup_file`). The path is a queued reference past the target limit, or a directory below the depth limit. `shell_skip_reason` has the nested `skip_reason`.

A shell record also has the shell labels of the `collection_error` record above, and the account of the file as `username`.

### `malformed_environment`

One source environment block that is not a dictionary. The record has `source_type`, `path`, `error`, and the raw value in `environment_variables_raw` (launchd) or `ls_environment_raw` (app). The raw value is kept, so the record does not set `partial`.

### `excluded_entry`

A path that the nested shell startup scan leaves out by design. The path is a startup directory that is a symbolic link to a file or to no file. Kangal emits it again as a record of this module. The record has `path` and `reason`. It does not set `partial`.

A path that macOS protects also gets an `excluded_entry` record. Kangal uses the rules in [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects) after EPERM in these steps:

- The no-follow `lstat` of a home in home discovery. `path` is the home, and `read_error` is `lstat: <error>`.
- The listing of a per-user launchd directory (`read_dir`), and the `lstat` of a per-user launchd plist (`lstat`).
- The `lstat` of a home `Applications` app root, a walk error below it (`walk`), and the `lstat` of an app `Info.plist` below it (`lstat`).
- The read of a plist below a home that gives no bytes (`read`). The record also has `file`, the file object of the plist `lstat`.

`path` is the path of the step, and `read_error` is `<stage>: <error>`. Kangal checks only a failed open. A listing that fails after the open stays a failure. When Kangal cannot read the file flags of the path and the home has the `UF_DATAVAULT` flag, `path` is the home.

Kangal does not write the protected paths of the nested shell startup scan again in this module. The `shell_startup_files` module writes these records. The nested scan cannot read these paths, so this module does not lose DYLD evidence. When `shell_startup_files` does not run, the counts of these paths are only in `shell_startup_status`. See [Shell startup files](shell_startup_files.md#excluded_entry).

A path with the `UF_DATAVAULT` flag is a data vault. Its `reason` is "protected by macOS (data vault, UF_DATAVAULT flag); only its Apple service can read it", and it counts in `data_vaults_excluded`. A path with no flag, when Kangal runs as root with Full Disk Access, is protected by macOS. Its `reason` is "protected by macOS (no UF_DATAVAULT flag); root with Full Disk Access cannot read it", and it counts in `protected_by_macos_excluded`.

The record also has `uf_datavault`. When Kangal could not read the file flags, `uf_datavault` is `null` and the record has `uf_datavault_error`. `username` is the account of the home, when the directory service gives one. Such a path does not set `partial`. It has no `collection_error` record, no `source_errors` entry and no `home_unreadable` issue. In all other cases, EPERM stays a failure and sets `partial`. When Kangal could not read the file flags, the failure record then has `uf_datavault_error`.

### `collection_status`

The last record of each run uses the standard fields of the [status record](../output/status-record.md). A failure to get the shared enrichment services gives a `failed` status with the error under `source_errors["enrichment_services"]`.

This module adds these fields. The [field reference](#field-reference) describes each field.

- Scanned sets: `dyld_source_types`, `variables_matched`, `launchctl_variables`, `launchctl_scopes`, `app_roots` and `uses_shell_startup_collection`.
- The nested `shell_startup_status`.
- Home discovery counters: `accounts_excluded` and `homes_excluded`.
- Counters of the paths that macOS protects: `data_vaults_excluded` and `protected_by_macos_excluded`. They are always present.
- Record and error counters: `dyld_variables_emitted`, `plist_error_records_emitted`, `plist_unparsed_count`, `plist_read_errors`, `error_records_emitted` and `malformed_environment_emitted`.
- launchd counters: `launchd_dirs_scanned_count`, `launchd_dirs_excluded` and `launchd_plists_checked_count`.
- App counters: `app_roots_scanned_count`, `app_roots_excluded`, `app_bundles_checked_count`, `app_info_plists_checked_count` and `app_depth_limit_skipped`.
- Shell counters: `shell_files_checked_count`, `shell_truncated_files_skipped`, `shell_limit_skipped`, `shell_entries_excluded`, `shell_symlinks_count` and `shell_non_regular_files_count`.
- Live counters: `launchctl_variables_checked_count`, `launchctl_scopes_checked_count`, `launchctl_getenv_calls_count` and `launchctl_gui_scopes_excluded`.
- Enrichment counters: `dylibs_enriched_count`, `dylib_enrichments_capped_count` and `checksum_failed_count`.

The `source_issues` kinds of this module are the home discovery kinds (see [Home discovery](../output/coverage.md#home-discovery)) and these kinds:

- `read`: Kangal kept only a prefix of a plist. The `plist_error` record has `evidence_partial: true`.
- `max_depth`: an app path is deeper than the walk limit. It also has a `skipped_path` record.
- `file_truncated`: a shell startup file has capped content, so DYLD assignments after the cap can be missed. It also has a `skipped_path` record.
- `enrichment`: the hash of an inserted dylib failed. The dylib keeps its `checksum_error`.
- `shell_startup_partial`: the nested shell startup scan is partial. Its `error` lists the partial reasons of `shell_startup_status`.

`shared_home`, `home_without_account` and `enrichment` do not set `partial`. Every other kind sets `partial`.

### `plist_error`

One plist that does not decode or that Kangal read only in part. The record keeps the `path`, `error`, and `raw_*` fields described below, and `file`, the [file metadata object](../output/record-schema.md#file-metadata-object) of the plist. The event time comes from the file metadata. When the record keeps every byte of the file, the plist counts in `plist_unparsed_count` and does not set `partial`. When it keeps only a prefix, the record has `evidence_partial: true` and the status has a `read` issue.
Kangal sends the bytes immediately instead of holding them until collection ends.
Large error records use [linked chunk events](../guide/output.md#large-output-records).

## Data formatting

- **DYLD variables:** one `record_kind: dyld_variable` record per discovered `DYLD_*` variable in file-backed carriers. Live `launchctl_environment` records require a successful lookup with a non-empty value. Lookups use the known insertion/search-path list in each available bootstrap scope.
- **Status:** the last record is the standard `collection_status` record, with the scan counters of this module.
- **Paths:** known path-list variables are split on `:`. Each parsed element records the raw segment, resolved path when possible, and a `resolution_error` when it cannot be resolved at rest. Empty path-list segments are preserved with `resolution_error: empty path`.
- **Dylib enrichment:** only `DYLD_INSERT_LIBRARIES` paths are enriched with file metadata, SHA-1, `signing`, and `notarization`.
- **Anomaly flagging:** inserted dylibs are marked anomalous when they are missing, unresolved, unsigned, confirmed as not notarized, directories, or cannot be statted/checksummed. An observation failure can produce false signing and notarisation values and both related anomaly flags. These values do not prove the assessments ran. Any emitted DYLD key with an explicitly empty value is marked with `empty_value`.

Forensic considerations and limitations:

- The app scan is intentionally bounded to common app roots. It does not perform a full-filesystem search for arbitrary `Info.plist` files.
- Shell parsing covers direct assignments such as `export DYLD_INSERT_LIBRARIES=...` and `launchctl setenv DYLD_LIBRARY_PATH ...`. Complex shell expansion, command substitution, and runtime-only values are surfaced as unresolved paths rather than executed.
- `launchctl getenv` records current live bootstrap state, not necessarily a persisted artifact. The collector checks the current bootstrap and discovered `gui/<uid>` bootstraps; inactive GUI bootstraps are counted in status and skipped.
- SIP removes DYLD variables from protected process launches.[^sip] Hardened Runtime can restrict library loading.[^runtime] Configured values do not prove successful injection.

Kangal reads only regular plist files and follows symlinks that point to regular files. It keeps at most 8 MiB for each read. A device or FIFO gives a `collection_error` record. A larger plist gives a `plist_error` record with the prefix and a `read` issue. Kangal does not parse a plist above the limit. It keeps the prefix bytes, the file size from `Fstat`, and a prefix hash. Large output records use [linked chunk events](../guide/output.md#large-output-records).

## Field reference

### `event_time`

**Source:** Source DYLD carrier or Kangal derivation

Source birth time, else modification time. Live, status, `collection_error`, `excluded_entry`, `skipped_path` and `malformed_environment` records use collection time. RFC3339Nano UTC.

### `event_time_desc`

**Source:** Source DYLD carrier or Kangal derivation

Timestamp description from the source, or `launchctl environment at collection time`. The status record has `collection_time (status record)`. A `collection_error` record has `collection_time (source error)`. An `excluded_entry` record has `collection_time (excluded entry)`. A `malformed_environment` record has `collection_time (malformed environment block)`. A `skipped_path` record has `collection_time (path skipped by a limit)`.

### `username`

**Source:** Directory service, or file ownership for a file outside a home

For a source in a home, the directory-service account name of the home. It is empty for a home that only the file system gives.

One exception is the home of the user that runs Kangal. That home keeps the account name from the
account database (`user.Current`), also when `dscl` failed or Kangal cannot list `/Users`. When the
`/Users` listing gives the same home without a name, the named fallback entry gives the name.

For a file outside any home, the file owner (`data.file.owner_user`). A live `gui/<uid>` record has the account name of its home, or is empty. For the
user that runs Kangal, that name can also come from the account database (see
`username` above). Empty on `current_bootstrap` and status records, and on `collection_error` records other than shell startup failures, which have the account of the file or home.

### `data.record_kind`

**Source:** Source DYLD carrier or Kangal derivation

`dyld_variable`, `collection_error`, `plist_error`, `malformed_environment`, `skipped_path`, `excluded_entry` or `collection_status`.

**collection_status conditions**

Zero variables with `partial: true` does not prove full coverage. Check `source_errors` and `source_issues` first.[^implementation]

### `data.source_type`

**Source:** Source DYLD carrier or Kangal derivation

launchd_environment, app_lsenvironment, shell_startup_file or launchctl_environment. A `malformed_environment` or `skipped_path` record has the source of the path. A `collection_error` record of a shell startup file has `shell_startup_file`. Other `collection_error` records, the `excluded_entry` records and the status record do not include this key.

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

The [file metadata object](../output/record-schema.md#file-metadata-object) of the source file (the plist `lstat`), on `dyld_variable` and `plist_error` records. Live values do not have this field. A shell startup file record gives this object unchanged.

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

Only true when the per-variable enrichment limit skips paths. The variable value keeps all paths, so the record does not have `evidence_partial`.

### `data.dylib_enrichment_skipped_count`

**Source:** Source DYLD carrier or Kangal derivation

Skipped unique paths; only when positive.

### `data.dylibs[].path`

**Source:** Source DYLD carrier or Kangal derivation

Parsed path; Kangal always includes this field.

### `data.dylibs[].canonical_path`

**Source:** Source DYLD carrier or Kangal derivation

Canonical path, only when different from path.

### `data.dylibs[].file`

**Source:** Source DYLD carrier or Kangal derivation

The [file metadata object](../output/record-schema.md#file-metadata-object) of the library, from a `stat` of its canonical path that follows links (`source: stat`). Present after every successful `stat`, also when the path is not a regular file. `sha1` in the object is the SHA-1 of the library, only after a successful digest.

### `data.dylibs[].stat_error`

**Source:** Source DYLD carrier or Kangal derivation

Failed stat or non-regular file. Such an entry has no signing or notarization object. A non-regular file still has its `file` object.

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

### `data.dyld_source_types`

**Source:** Source DYLD carrier or Kangal derivation

The four inspected source types. Status only.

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

### `data.dyld_variables_emitted`

**Source:** Source DYLD carrier or Kangal derivation

Variable records prepared.

### `data.plist_error_records_emitted`

**Source:** Kangal derivation

Number of `plist_error` records.

### `data.plist_unparsed_count`

**Source:** Kangal derivation

Number of plists that do not decode and whose `plist_error` record keeps every byte. A value above zero does not set `partial`.

### `data.plist_read_errors`

**Source:** Kangal derivation

Number of plists that Kangal read only in part. Each one has a `plist_error` record with `evidence_partial: true` and a `read` issue. A value above zero sets `partial`.

### `data.error_records_emitted`

**Source:** Kangal derivation

Number of `collection_error` records for source paths, live lookups and forwarded shell records. Home-discovery records are not in this count.

### `data.launchd_dirs_scanned_count`

**Source:** Source DYLD carrier or Kangal derivation

Launchd directories read.

### `data.launchd_dirs_excluded`

**Source:** Source DYLD carrier or Kangal derivation

Launchd directories that do not exist.

### `data.launchd_plists_checked_count`

**Source:** Source DYLD carrier or Kangal derivation

Launchd plists inspected.

### `data.app_roots_scanned_count`

**Source:** Source DYLD carrier or Kangal derivation

Application roots read.

### `data.app_roots_excluded`

**Source:** Source DYLD carrier or Kangal derivation

Application roots that do not exist.

### `data.app_bundles_checked_count`

**Source:** Source DYLD carrier or Kangal derivation

Application bundles inspected.

### `data.app_info_plists_checked_count`

**Source:** Source DYLD carrier or Kangal derivation

Info.plist files inspected.

### `data.shell_files_checked_count`

**Source:** Source DYLD carrier or Kangal derivation

Shell files with available content.

### `data.launchctl_variables_checked_count`

**Source:** Source DYLD carrier or Kangal derivation

Number of selected live variable names, independent of scope count or lookup success.

### `data.launchctl_scopes_checked_count`

**Source:** Source DYLD carrier or Kangal derivation

Live scopes inspected.

### `data.launchctl_getenv_calls_count`

**Source:** Source DYLD carrier or Kangal derivation

Live getenv calls.

### `data.launchctl_gui_scopes_excluded`

**Source:** Source DYLD carrier or Kangal derivation

GUI scopes with no session at collection. They have no live environment, so they do not set `partial`.

### `data.dylibs_enriched_count`

**Source:** Source DYLD carrier or Kangal derivation

Dylib entries prepared.

### `data.dylib_enrichments_capped_count`

**Source:** Source DYLD carrier or Kangal derivation

Paths that the enrichment limit did not enrich. A record with `dylib_enrichment_truncated: true` shows these paths in its variable value. Enrichment only adds context to the record, so a value above zero does not set `partial`.

### `data.checksum_failed_count`

**Source:** Kangal derivation — SHA-1 service

Status only. Number of inserted-library hash attempts that failed during file observation or hashing.
Each affected library keeps its `checksum_error`, and the status has an `enrichment` issue. The hash only adds context to the record, so a value above zero does not set `partial`.

### `data.malformed_environment_emitted`

**Source:** Source DYLD carrier or Kangal derivation

Number of `malformed_environment` records: source environment blocks that were not dictionaries. The records keep the raw value, so a value above zero does not set `partial`.

### `data.app_depth_limit_skipped`

**Source:** Kangal derivation

Number of app paths deeper than the walk limit. Kangal does not inspect them. Each one has a `skipped_path` record and a `max_depth` issue. A value above zero sets `partial`.

### `data.shell_truncated_files_skipped`

**Source:** Kangal derivation

Number of shell startup files with capped content. DYLD assignments after the cap can be missed. Each one has a `skipped_path` record and a `file_truncated` issue. A value above zero sets `partial`.

### `data.shell_limit_skipped`

**Source:** Kangal derivation

Number of shell startup paths that the nested shell startup scan did not collect because of a limit. Each one has a `skipped_path` record. A value above zero sets `partial`.

### `data.shell_symlinks_count`

**Source:** Kangal derivation

Number of shell startup files that are symbolic links. The nested scan does not follow a link, by design. It collects the link target as a referenced file, and this module checks that file. A value above zero does not set `partial`.

### `data.shell_non_regular_files_count`

**Source:** Kangal derivation

Number of shell startup files that are not regular files, for example a FIFO. The nested scan does not read them, by design. A value above zero does not set `partial`.

### `data.skip_reason`

**Source:** Kangal derivation

Only on `skipped_path` records. Why the DYLD check leaves the path out, fully or in part. The cause is the app walk depth limit, capped shell content, or a limit of the nested shell startup scan.

### `data.shell_skip_reason`

**Source:** Nested shell startup scan

Only on a `skipped_path` record of a path that the nested shell startup scan did not collect. The `skip_reason` of the nested file record.

### `data.shell_source_type`

**Source:** Nested shell startup scan

On `collection_error` and `skipped_path` records of shell startup paths, when the nested record has it. The `source_type` of the nested shell startup record: `user_startup_file`, `system_startup_file`, `referenced_file`, or another value for a record kind that this module does not inspect.

### `data.shell_record_kind`

**Source:** Nested shell startup scan

On `collection_error` and `skipped_path` records of shell startup paths, when the nested record has it. The `record_kind` of the nested shell startup record. A value other than `file` is a record kind that this module does not inspect.

### `data.shell_scope`

**Source:** Nested shell startup scan

On `collection_error` and `skipped_path` records of shell startup paths, when the nested record has it. The `scope` of the nested shell startup record: `user` or `system`.

### `data.shell_load_phase`

**Source:** Nested shell startup scan

On `collection_error` and `skipped_path` records of shell startup paths, when the nested record has it. The `load_phase` of the nested shell startup record.

### `data.shell_family`

**Source:** Nested shell startup scan

On `collection_error` and `skipped_path` records of shell startup paths, when the nested record has it. The `shell_family` of the nested shell startup record.

### `data.home`

**Source:** Nested shell startup scan

On `collection_error` and `skipped_path` records of shell startup paths, when the nested record has it. The home of a user source. A `dyld_variable` record has it in `carrier.home`.

### `data.home_user`

**Source:** Nested shell startup scan

On `collection_error` and `skipped_path` records of shell startup paths, when the nested record has it. The directory-service account name of the home. A `dyld_variable` record has it in `carrier.home_user`.

### `data.read_error`

**Source:** Nested shell startup scan, or Kangal derivation — macOS protected-path rule

On `collection_error` and `skipped_path` records of shell startup paths, when the nested record has it. The `read_error` of the nested shell startup record: why the content is not available. Also on an `excluded_entry` record of a path that macOS protects. There it is the EPERM error as `<stage>: <error>`.

### `data.integrity_issues`

**Source:** Nested shell startup scan

On `collection_error` and `skipped_path` records of shell startup paths, when the nested record has it. The `integrity_issues` of the nested shell startup record.

### `data.content_truncated`

**Source:** Nested shell startup scan

On `collection_error` and `skipped_path` records of shell startup paths, when the nested record has it. `true` when the nested shell startup record has capped content.

### `data.referenced_by`

**Source:** Nested shell startup scan

On `collection_error` and `skipped_path` records of shell startup paths, when the nested record has it. The file that holds the reference, for a referenced shell file.

### `data.reference_kind`

**Source:** Nested shell startup scan

On `collection_error` and `skipped_path` records of shell startup paths, when the nested record has it. The kind of reference, for a referenced shell file.

### `data.reference_directive`

**Source:** Nested shell startup scan

On `collection_error` and `skipped_path` records of shell startup paths, when the nested record has it. The reference text, for a referenced shell file.

### `data.ref_depth`

**Source:** Nested shell startup scan

On `collection_error` and `skipped_path` records of shell startup paths, when the nested record has it. The reference depth, for a referenced shell file.

### `data.unchecked_files`

**Source:** Nested shell startup scan

Only on a forwarded `collection_error` record of a home that is not searchable. The candidate startup paths that the nested scan did not check. See [shell_startup_files](shell_startup_files.md#dataunchecked_files).

### `data.uf_datavault`, `data.uf_datavault_error`

**Source:** Kangal derivation — macOS protected-path rule

On an `excluded_entry` record of a path that macOS protects. `uf_datavault` is `true` for a data vault, `false` for no flag, and `null` when Kangal could not read the file flags. `uf_datavault_error` tells why Kangal could not read the flags. It is also on a `collection_error` record when EPERM stays a failure and Kangal could not read the flags. See [`excluded_entry`](#excluded_entry).

### `data.shell_entries_excluded`

**Source:** Kangal derivation

Number of `excluded_entry` records from the nested shell startup scan for the paths that it leaves out by design. The protected paths of the nested scan are not in this count: they are in `shell_startup_status`. A value above zero does not set `partial`.

### `data.uses_shell_startup_collection`

**Source:** Source DYLD carrier or Kangal derivation

Always true. The shared shell startup collector supplies shell records.

### `data.shell_startup_status`

**Source:** Source DYLD carrier or Kangal derivation

Full copied shell collector status, only when received. See the [shell status inventory](shell_startup_files.md#field-reference). This copy does not report home discovery, so it does not include `accounts_excluded` or `homes_excluded`. This module reports home discovery in its own status.

### `data.source`

**Source:** Kangal derivation — home discovery

The failed source: `dscl`, `/Users`, `launchctl`, or the failed path. The same name is a key in the status `source_errors` map. Included only on `collection_error` records.

### `data.error`

**Source:** Kangal derivation — home discovery or source access

The failure text of the failed source. For a `dscl` failure, it can include a preview of the `dscl` standard error. Included only on `collection_error` records.

The preview keeps at most 512 bytes. Valid UTF-8 text follows `stderr:` in quotes. Other bytes follow `stderr_base64:` as base64. A cut preview ends with `[truncated after 512 bytes]`.

For a source path or live lookup, the text starts with the stage:

- `read_dir`: a launchd directory cannot be read.
- `lstat`: an app root, a launchd plist or an app `Info.plist` cannot be read, or a configured app root is not a directory.
- `read`: a plist gives no bytes (for example a device or FIFO), or a shell startup record has no content to inspect.
- `walk`: the app root walk failed under a path.
- `inspect`: a shell startup record kind that this module does not inspect.
- The command, for a `launchctl getenv` lookup.

A forwarded shell record keeps the error text of [shell_startup_files](shell_startup_files.md#dataerror).

### `data.path`

**Source:** Kangal derivation — home discovery or source access

The failed path or `/Users`. A `launchctl` record has no path. Included on `collection_error`, `plist_error`, `malformed_environment`, `skipped_path` and `excluded_entry` records.

### `data.accounts_excluded`

**Source:** Kangal derivation — home discovery

Status only. Included when home discovery ran. Count of directory-service accounts and home values that give no home. The causes are no home value, `/var/empty`, a relative path, or a path that does not exist. The home of the user that runs Kangal also counts when the account database gives an empty or relative home.

### `data.homes_excluded`

**Source:** Kangal derivation — home discovery

Status only. Included when home discovery ran. Count of `/Users` entries that are not homes: `/Users/Shared` and entries that are neither directories nor symlinks.

### `data.data_vaults_excluded`, `data.protected_by_macos_excluded`

**Source:** Kangal derivation — home discovery

Status only. Always present, also when the counts are 0. Counts of homes and paths below homes that macOS protects. `data_vaults_excluded` counts the paths with the `UF_DATAVAULT` flag. `protected_by_macos_excluded` counts the paths with no flag that gave EPERM while Kangal ran as root with Full Disk Access. Each one has an `excluded_entry` record. These counts do not include the paths that the nested shell startup scan finds protected. See `shell_startup_status`. They do not set `partial`. See [`excluded_entry`](#excluded_entry).

### `data.raw_sha1`

**Source:** Source DYLD carrier or Kangal derivation

SHA-1 of full non-empty malformed plist bytes, when available.

### `data.raw_size`

**Source:** Source DYLD carrier or Kangal derivation

Full malformed plist byte count, when available.

### `data.raw_base64`

**Source:** Source DYLD carrier or Kangal derivation

All malformed plist bytes read, up to 8 MiB. Larger JSON records use [linked chunk events](../guide/output.md#large-output-records).

### `data.raw_truncated`

**Source:** Bounded plist read

`true` when Kangal kept only a prefix. Kangal does not parse those bytes.

### `data.raw_prefix_sha1`

**Source:** Prefix bytes that Kangal kept

SHA-1 of the prefix that Kangal kept. This is not a hash of the full file.
`raw_sha1` is absent for a partial read.

### `data.raw_original_length`

**Source:** `Fstat` for a partial read, or the full byte count for a finished read

File size in bytes. A concurrent change can make the initial `Fstat` size stale.

### `data.evidence_partial`

**Source:** Plist read or parse error

`true` on these records:

- A `plist_error` record that keeps only a prefix of the plist.
- A `skipped_path` record.

A failed dylib hash or a capped dylib enrichment does not set it. The status counts the records above in `evidence_partial_emitted`.

### `data.environment_variables_raw`

**Source:** Source DYLD carrier or Kangal derivation

Malformed non-null launchd environment block, when available.

### `data.ls_environment_raw`

**Source:** Source DYLD carrier or Kangal derivation

Malformed non-null app environment block, when available.

### `data`

**Source:** Module output

These fields use full JSON paths. Fields apply only to the stated record or parent object.[^implementation]

If file observation fails, signing and notarisation checks do not run. Both objects contain `false` and an error; notarisation has no `assessment_status`. The record can also have `dylib_unsigned` and `dylib_not_notarized`. Read `checksum_error` and both assessment errors before you interpret these values. A digest failure after successful observation lets both checks run. An assessment can use the containing bundle as `assessment_target`.[^implementation]

All counters below occur on status records, including zero values.

## Retention period

File-backed DYLD carriers persist until the source plist, application bundle, or shell startup file is removed or edited. `launchctl getenv` values are live state and generally last only for the relevant bootstrap/session lifetime unless re-established by a persisted carrier.

## Example output

This example shows selected fields. Live-test notes for this example are not available. The record identifier is not shown.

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
        "file": {
          "access_mask": 493,
          "accessed_time": "2026-06-20T08:14:01Z",
          "accessed_time_raw": "1781943241.000000000",
          "birth_time": null,
          "birth_time_raw": null,
          "changed_time": "2026-06-20T08:14:01Z",
          "changed_time_raw": "1781943241.000000000",
          "device": 16777234,
          "flags": 0,
          "gid": 20,
          "inode": 9598755,
          "link_count": 1,
          "logical_size": 18432,
          "mode": 33261,
          "modified_time": "2026-06-20T08:14:01Z",
          "modified_time_raw": "1781943241.000000000",
          "object_type": "regular",
          "owner_group": "staff",
          "owner_user": "john.doe",
          "path": "/Users/john.doe/Library/Application Support/.cache/payload.dylib",
          "sha1": "1f8ac10f23c5b5bc1167bda84b833e5c057a77d2",
          "source": "stat",
          "stat_generation": 0,
          "uid": 501,
          "write_generation": null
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
    },
    "file": {
      "access_mask": 420,
      "accessed_time": "2026-06-20T08:14:01Z",
      "accessed_time_raw": "1781943241.000000000",
      "birth_time": "2026-06-20T08:14:01Z",
      "birth_time_raw": "1781943241.000000000",
      "changed_time": "2026-06-20T08:14:01Z",
      "changed_time_raw": "1781943241.000000000",
      "device": 16777234,
      "flags": 0,
      "gid": 20,
      "inode": 3072814,
      "link_count": 1,
      "logical_size": 612,
      "mode": 33188,
      "modified_time": "2026-06-20T08:14:01Z",
      "modified_time_raw": "1781943241.000000000",
      "object_type": "regular",
      "owner_group": "staff",
      "owner_user": "john.doe",
      "path": "/Users/john.doe/Library/LaunchAgents/com.example.agent.plist",
      "source": "lstat",
      "stat_generation": 0,
      "uid": 501,
      "write_generation": null
    }
  }
}
```

## References

[^dyld]: [Apple, dyld manual](https://github.com/apple-oss-distributions/dyld/blob/main/doc/man/man1/dyld.1).
[^sip]: [Apple, System Integrity Protection runtime protections](https://developer.apple.com/library/archive/documentation/Security/Conceptual/System_Integrity_Protection_Guide/RuntimeProtections/RuntimeProtections.html).
[^runtime]: [Apple, Hardened Runtime](https://developer.apple.com/documentation/security/hardened-runtime).
[^implementation]: [Kangal DYLD implementation](https://github.com/DataDog/kangal/blob/main/internal/modules/system/dyld_environment.go) and [enrichment helpers](https://github.com/DataDog/kangal/blob/main/internal/modules/system/enrichment.go).
