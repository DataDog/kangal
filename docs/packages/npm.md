---
new: true
---
# npm packages

**Category**: Packages<br>
**Evidence type**: Shared filesystem candidates + JSON (`package.json`)<br>
**Default paths**: `$(npm root -g)`, `/usr/local/lib/node_modules`, `/opt/homebrew/lib/node_modules`, `/usr/lib/node_modules`, `~/.nvm/versions/node/*/lib/node_modules`, and local project `node_modules` directories<br>
**Source code**: `internal/modules/packages/npm.go`<br>
**Last updated**: 2026-11-17

## Description

### Evidence context

Installed npm package artifacts contain package names, versions, paths and manifest data. Directory ownership does not prove who installed a package, and directory times do not give an exact installation time.

### What Kangal collects

Kangal collects package candidates from global roots and structural `node_modules` paths, including nested packages. It can read manifests through package-slot symlinks without walking their target subtrees.[^pnpm-layout] Manifest dependency lists do not limit discovery.

## Artifacts used

### Key npm concepts

- **`package.json`**: The manifest file for Node.js projects and packages. It
  contains fields such as name, version, and dependency declarations.
- **`node_modules/`**: The directory where npm installs local or global
  packages.[^npm-folders]

### Timestamp limitations

The package manifest does not give Kangal a dedicated installation timestamp.
Directory timestamps are approximate indicators and have these limits:[^npm-package-json]

- **Reset by clean installs**: `npm ci` deletes and recreates `node_modules`
- **Reset by reinstalls**: `npm install` after deletion creates new timestamps
- **Affected by moves**: Copying/moving projects may alter timestamps
- **Updated by modifications**: Any file changes update modification times

Directory creation time is generally more stable than modification time. The
module uses it when the filesystem reports it as available.

### Shared filesystem discovery

`npm_packages` declares `FilesystemInterestNPMManifests`. The orchestrator
creates one shared Darwin filesystem provider for all selected filesystem
consumers. It registers one bounded npm queue before execution. `Plan` and
provider `Prepare` perform no filesystem I/O. Root discovery and walking start
during source `Run`, after the scheduler admits the complete filesystem cohort.

The source discovers:

- each eligible user home and `/var/root` when Kangal runs as root;
- the current user's home for a non-root run;
- the effective `npm root -g`;
- `/usr/local/lib/node_modules`, `/opt/homebrew/lib/node_modules`, and
  `/usr/lib/node_modules`; and
- NVM global roots below the selected homes.[^nvm-global]

It validates final root entries without following symlinks, sorts and
exact-deduplicates roots, and retains nested explicit npm roots. The parent walk
treats a nested root as a partition boundary, so the subtree is walked once and
its candidates retain the explicit npm root. A missing optional common or NVM
path is normal. Other command, lookup, read, or type failures appear as
root-discovery issues for the npm route. They do not make an IDE-only route
partial. Each admitted root is read with Darwin
`getattrlistbulk(2)`[^apple-getattrlistbulk] with four directory readers, each
with a 64 KiB buffer, and a cache of up to 16 parent directory descriptors. A
queue holds at most 64 npm candidates. The source routes each match as it finds
it and keeps no complete path catalog or disk spool.

The npm interest identifies layout entries instead of matching every file named
`package.json`:

- the first reachable local `node_modules` directory outside another
  `node_modules` is a project anchor;
- an entry directly below `node_modules` is an unscoped package slot; and
- an entry below one real `@scope` directory is a scoped package slot.

The same package-slot rule applies below nested `node_modules` directories on
real traversed paths. The
provider uses a real scope directory only for traversal. If a direct `@scope`
entry is a symlink, file, or other non-directory, the provider routes that scope
container once but does not enter or resolve it. The child package names are
therefore unavailable. A future expansion must be an explicit central-provider
policy, not a private module walk.

The provider does not route an explicit global root or a nested `node_modules`
directory as a project anchor. It does not open `package.json` or parse
dependency declarations. The module validates and parses the manifest after it
receives the directory candidate.

For home discovery, the npm interest excludes hidden directories except `.config`.
It also excludes `Library`, `Applications`, `Movies`, `Music`, `Pictures`, `Public`,
`Downloads`, and `__pycache__`. It also excludes home-relative `go/pkg` trees.
The `GOPATH` environment variable does not change these exclusions. An explicit root with final path
component `node_modules` bypasses these home-route exclusions.
Within an installed package, the walker prunes `.bin`, `.pnpm`, and unrelated package content. It descends only
where npm layout can lead to another structural package slot.

Interest policies remain separate. When `ide_automation` and `npm_packages` run
together, the IDE rule can prune `node_modules` from the IDE route while the npm
rule keeps that subtree open. Both modules receive their candidates during the
same source run.

### Manifest reading and package classification

The shared provider supplies directory metadata only. For a normal directory
package slot, the module opens the directory without following a link and reads
its `package.json` relative to that directory. For a local `node_modules`
anchor, it opens the parent project directory and reads the sibling project manifest. It
checks stable device and inode identity before it trusts the candidate, reads
the manifest with a 64 KiB buffer, and retains at most 8 MiB. It computes
lowercase SHA-1 across the complete byte stream and checks the open descriptors
again after the read.

A package manager can represent a package slot as a symlink. The shared walker
keeps the original link and never enters it. The npm parser can explicitly
resolve this one link type because it is part of the installed-package layout.
It tries to validate the resolved package and read that package's manifest
through the same safe, bounded flow. It does not enumerate the target subtree
or a nested `node_modules` below that target. Thus, packages reachable only
through the link target are not collected through this path. The link record
always sets `target_packages_unexpanded=true` and `evidence_partial=true`,
whether or not target or manifest access succeeds. The output keeps the
original candidate path, link text, complete walker observation, and available
resolved-target evidence. An unsafe or unavailable target adds its specific
diagnostic; it is not silently skipped.

A non-directory direct `@scope` entry is different from a package-slot link.
The npm parser does not open or resolve it. It emits one durable partial record
with `discovery_role="scope_container"`, `target_followed=false`, and
`scope_packages_unexpanded=true`. The record keeps the complete walker
observation and the link text when the scope container is a symlink. It cannot
name packages below the blocked container.

The module puts the complete parsed object in `data.manifest`. It also mirrors
non-conflicting manifest keys at the `data` top level for compatibility.
Collector-owned top-level keys always win. Thus, a manifest key such as
`filesystem_observation` remains available in `data.manifest` but cannot replace
the collector's evidence. If the collector has no value for a reserved
diagnostic key, the module does not mirror the source value under that name. If
a present manifest is too large for the retained
buffer, its complete byte length and SHA-1 remain available, and the module does
not parse an incomplete JSON prefix. Missing, unreadable, non-regular,
malformed, changed, or truncated manifests produce partial records with the
available raw and metadata evidence. When retained manifest bytes are valid
UTF-8, `manifest_raw` contains readable text and `manifest_raw_encoding` is
`utf-8`. When they are not valid UTF-8, `manifest_raw` contains base64 and the
encoding field is `base64`. When present, `manifest_retained_bytes` counts the
original retained bytes, not the length of their text or base64 representation.

Package and dependency classification comes from the candidate root and npm
path structure. It does not depend on candidate arrival order. The
`installed_by` value uses bounded parser context or a safe on-demand read of the
parent manifest. The parser keeps at most 1,024 parent-name cache entries. A
decoded parent name can use at most 4 KiB in that attribution cache. If it is
larger, the parent record still keeps the complete source value in
`data.manifest`. A child record uses the path-derived parent name, adds
`installed_by_lookup_error`, and becomes partial. The cache reuses both
successful attribution and diagnostics without another parent read until an
entry is replaced or evicted. Any parent-attribution diagnostic makes each
affected child partial. The module does not keep a complete package graph, wait
for the walk to finish, or perform a private recursive scan.

Every candidate evidence record includes the complete shared observation at
`data.filesystem_observation`. It contains the root, unresolved candidate path,
entry type, matched interests, link text, observation error, and all standard
walker metadata. Every supported metadata key is present. `null` means the
filesystem did not return the value; numeric zero remains a valid value.

## Record kinds

### `package`

Each candidate produces one `package` record. The `discovery_role` identifies
a package slot, a local project anchor, or a blocked scope container.

### `collection_status`

When consumption ends without an error, the module emits one terminal `collection_status` record. A provider
failure in the returned summary can also produce this record.

## Data formatting

Package timestamps use UTC RFC3339Nano. The `event_time` field uses available
birth time, then modification time, then collection time. Status records use
collection completion time. An available zero filesystem timestamp means the
Unix epoch.

The module keeps source JSON types. It does not enforce the npm schema on
mirrored manifest values. Raw manifest bytes use UTF-8 text when valid, or
base64 otherwise. The parser does not decode a truncated JSON prefix as a full manifest.

## Field reference

### `module`

**Source:** Module

Module name, `npm_packages`.

### `category`

**Source:** Module

Category name, `packages`.

### `collection_id`

**Source:** Collection context

Collection identifier. Can be empty.

### `hostname`

**Source:** Collection context

Host name.

### `collected`

**Source:** Module clock

Record collection time in UTC RFC3339Nano.

### `tool`

**Source:** Kangal

Tool name, `kangal`.

### `tool_version`

**Source:** Kangal

Tool version.

### `data`

**Source:** Module

Fields for the indicated record kind.

These fields use the `data` prefix and occur only on `collection_status`.
All keys occur on each status record. `source_roots` can be `null` after a failure with no
summary. `source_issues` is an array, including when empty.


fields are grouped where they share one lifecycle. The `data.name` and similar
source-field sections describe compatibility mirrors. `data.manifest` is the
full source object. Kangal keeps other source keys verbatim in this object.
Kangal also keeps non-conflicting keys verbatim at the `data` top level.
Each source mirror is omitted when its key is missing from the source.
A source value can be `null`. The parser does not enforce the npm schema.

Both record kinds have these envelope fields.

### `source_path`

**Source:** Derived — package or project directory

Absolute path for the package or project evidence. A local anchor keeps its
candidate path until the module safely opens and identifies the parent project.
Then this field uses the parent project path, including records with later
manifest-read or parse errors. The candidate anchor path stays in
`data.filesystem_observation.path` and `data.node_modules_path`.

For a package-slot symlink or blocked scope container, this field keeps the
candidate slot path. It does not use the resolved target path. Status records
have no source path. JSON omits `source_path` when empty.

### `data.filesystem_observation`

**Source:** Shared Darwin filesystem provider

Every package record has this object. The first table uses the
`data.filesystem_observation` prefix. The metadata table uses the
`data.filesystem_observation.metadata` prefix. The object has all observation keys.
Unavailable metadata values are `null`. Returned zero values are valid.
The [timeline field reference](../filesystem/filesystem_timeline.md#datafilesystem_observationmetadata)
explains the shared metadata source rules.

### `data.filesystem_observation.root`

**Source:** Shared walker

Top-level scan root that discovered the path.

### `data.filesystem_observation.path`

**Source:** Live namespace

Absolute unresolved discovery path.

### `data.filesystem_observation.name`

**Source:** Live namespace

Final path component.

### `data.filesystem_observation.entry_type`

**Source:** Darwin directory entry

Go file-type string for the observed entry. It is separate from the full POSIX mode.

### `data.filesystem_observation.entry_type_raw`

**Source:** Darwin directory entry

Numeric Go file-type bit mask.

### `data.filesystem_observation.interests`

**Source:** Derived

Shared-walker routes that matched this observation. This module receives the `npm_manifests` interest.

### `data.filesystem_observation.symlink_target`

**Source:** `readlink(2)`

Link text for a symlink, or `null`. The provider does not follow the target. An empty string can mean that link text was not available. `observation_error` gives the diagnostic.

### `data.filesystem_observation.observation_error`

**Source:** Shared walker

Combined entry-observation problem, or `null`. This value identifies entry metadata errors.

### `data.filesystem_observation.metadata`

**Source:** Darwin metadata source

Full metadata object, described below.

The table uses the `data.filesystem_observation.metadata` prefix.
The object has all keys. Values that are not available are `null`. Numeric zero is valid.

The root record usually has source `fstat`. Child records usually have
source `getattrlistbulk`. A rare object-type fallback has source
`getattrlistbulk+fstatat`.

### `data.filesystem_observation.metadata.source`

**Source:** Derived

Metadata acquisition method: usually `fstat`, `getattrlistbulk`, or `getattrlistbulk+fstatat`.

### `data.filesystem_observation.metadata.device`

**Source:** `ATTR_CMN_DEVID` or `stat.st_dev`

Device identity. Bulk child records request `FSOPT_RETURN_REALDEV` and identify the physical backing volume. Root `fstat` can show the logical APFS volume-group device. The device and inode pair identifies an object.

### `data.filesystem_observation.metadata.inode`

**Source:** `ATTR_CMN_FILEID` or `stat.st_ino`

Object identifier on the device. Two paths with the same device and inode can be hard links or namespace aliases to one object.

### `data.filesystem_observation.metadata.stat_generation`

**Source:** `stat.st_gen`

Stat generation when available. It is usually `null` for a bulk child entry.

### `data.filesystem_observation.metadata.write_generation`

**Source:** `ATTR_CMN_GEN_COUNT`

Darwin write generation when available. Zero is invalid and becomes `null`. This value is not `stat_generation`.

### `data.filesystem_observation.metadata.object_type`

**Source:** `ATTR_CMN_OBJTYPE` or fallback stat type

Raw Darwin vnode type. A no-follow `fstatat` can recover a missing type. Separate transition-target checks do not replace this bulk field.

### `data.filesystem_observation.metadata.access_mask`

**Source:** `ATTR_CMN_ACCESSMASK` or stat mode

Permission bits without the object-type bits.

### `data.filesystem_observation.metadata.mode`

**Source:** Derived from returned type and access bits, or stat mode

Combined POSIX object type and permission bits when both parts are available.

### `data.filesystem_observation.metadata.link_count`

**Source:** `ATTR_FILE_LINKCOUNT`, `ATTR_DIR_LINKCOUNT`, or `stat.st_nlink`

Source-native link count. APFS directory bulk counts exclude `.` and `..`. Native stat counts can differ.

### `data.filesystem_observation.metadata.uid`

**Source:** `ATTR_CMN_OWNERID` or `stat.st_uid`

Numeric owner ID from the provider. Package attribution uses the opened directory UID.

### `data.filesystem_observation.metadata.gid`

**Source:** `ATTR_CMN_GRPID` or `stat.st_gid`

Numeric group ID. The module does not resolve a group name.

### `data.filesystem_observation.metadata.logical_size`

**Source:** `ATTR_FILE_DATALENGTH`, `ATTR_DIR_DATALENGTH`, or `stat.st_size`

Logical byte size. This is not physical allocation.

### `data.filesystem_observation.metadata.flags`

**Source:** `ATTR_CMN_FLAGS` or `stat.st_flags`

Numeric Darwin file flags.

### `data.filesystem_observation.metadata.atime_sec`

**Source:** `ATTR_CMN_ACCTIME` or `stat.st_atimespec`

Access time as Unix seconds.

### `data.filesystem_observation.metadata.atime_nsec`

**Source:** `ATTR_CMN_ACCTIME` or `stat.st_atimespec`

Access time as nanoseconds.

### `data.filesystem_observation.metadata.atime_formatted`

**Source:** `ATTR_CMN_ACCTIME` or `stat.st_atimespec`

Access time as UTC RFC3339Nano text.

### `data.filesystem_observation.metadata.mtime_sec`

**Source:** `ATTR_CMN_MODTIME` or `stat.st_mtimespec`

Content-modification time as Unix seconds. Shared observation metadata. See [event_time](#event_time) for birth-time priority and the source used for opened directories or placeholders.

### `data.filesystem_observation.metadata.mtime_nsec`

**Source:** `ATTR_CMN_MODTIME` or `stat.st_mtimespec`

Content-modification time as nanoseconds. Shared observation metadata. See [event_time](#event_time) for birth-time priority and the source used for opened directories or placeholders.

### `data.filesystem_observation.metadata.mtime_formatted`

**Source:** `ATTR_CMN_MODTIME` or `stat.st_mtimespec`

Content-modification time as UTC RFC3339Nano text. Shared observation metadata. See [event_time](#event_time) for birth-time priority and the source used for opened directories or placeholders.

### `data.filesystem_observation.metadata.ctime_sec`

**Source:** `ATTR_CMN_CHGTIME` or `stat.st_ctimespec`

Metadata-change time as Unix seconds. This is not creation time.

### `data.filesystem_observation.metadata.ctime_nsec`

**Source:** `ATTR_CMN_CHGTIME` or `stat.st_ctimespec`

Metadata-change time as nanoseconds. This is not creation time.

### `data.filesystem_observation.metadata.ctime_formatted`

**Source:** `ATTR_CMN_CHGTIME` or `stat.st_ctimespec`

Metadata-change time as UTC RFC3339Nano text. This is not creation time.

### `data.filesystem_observation.metadata.btime_sec`

**Source:** `ATTR_CMN_CRTIME` or `stat.st_birthtimespec`

Filesystem birth time as Unix seconds.

### `data.filesystem_observation.metadata.btime_nsec`

**Source:** `ATTR_CMN_CRTIME` or `stat.st_birthtimespec`

Filesystem birth time as nanoseconds.

### `data.filesystem_observation.metadata.btime_formatted`

**Source:** `ATTR_CMN_CRTIME` or `stat.st_birthtimespec`

Filesystem birth time as UTC RFC3339Nano text.

### `data.manifest_sha1`

**Source:** Derived — full `package.json` byte stream

Lowercase SHA-1 over the complete manifest stream. It remains a whole-file
value when retained content reaches the parser's memory limit. SHA-1 is
correlation evidence, not proof of authenticity. The key is omitted if the
read did not reach end-of-file.

### `data.record_kind`

**Source:** Module candidate processing

`package` for each candidate evidence record.

`collection_status` identifies the terminal record.

Every package record has `record_kind`, `discovery_role`, `path_installed`,
`filesystem_observation`, and `evidence_partial`. Other fields occur only
when the applicable operation supplies them. Missing optional keys are omitted,
not set to `null`, except that a source JSON `null` gives `manifest: null`.
An opened directory supplies `directory_identity`,
`dir_created`, and `dir_modified`. Placeholder records omit these three keys.

**package conditions**

A candidate can produce partial evidence when the walker observation is
incomplete, a package-slot link target subtree is not expanded, a package-slot
link is unsafe, a candidate is not a directory, a direct scope container cannot
be expanded, the package or manifest cannot be opened safely, the manifest
changes during collection, the read fails, JSON is malformed, required package
identity is absent, a parent name exceeds the 4 KiB attribution limit, another
parent-attribution read, parse, validation, integrity, or storage diagnostic
occurs, or the manifest exceeds the 8 MiB retained-content limit. The record keeps the complete walker observation, the original path, available
raw or parsed data, the whole-stream SHA-1 when the read completes, and the
applicable diagnostic. A truncated JSON prefix is not parsed as a complete
manifest. Invalid UTF-8 retained bytes use base64 so JSON output does not
replace or lose the original byte values. A blocked scope-container record has no manifest or child package names. It
sets `evidence_partial=true` and `scope_packages_unexpanded=true`. This is a
visible coverage boundary, not an empty scope. A package-slot link record can contain a complete target manifest, but it still
sets `evidence_partial=true` and `target_packages_unexpanded=true`. The module
does not list nested package names below the link target. This is a second
explicit coverage boundary.

**collection_status conditions**

A handle
acquisition failure attempts to emit it with `acquisition_error`. Cancellation, output failure, or another `Consume` error can stop collection
without status. Without status, full coverage is not known. Previously
emitted records contain evidence. The status separates shared-source values from npm parser values. Use this status to distinguish a clean empty result from incomplete discovery
or parsing.

### `data.discovery_role`

**Source:** Module candidate processing

`package_directory`, `local_node_modules_anchor`, or `scope_container` identifies the candidate role.

### `data.manifest`

**Source:** Decoded `package.json`

Full decoded source object. JSON `null` stays `null` and produces validation errors. Kangal keeps conflicting source keys inside this container.

### `data.node_modules_path`

**Source:** Module candidate processing

Candidate local anchor path. Only occurs on local project records.

### `data.manifest_path`

**Source:** `package.json` byte stream

Manifest path below the package or project path. Package-slot links keep the candidate slot path.

### `data.manifest_bytes`

**Source:** `package.json` byte stream

Number of bytes read. After end-of-file, this is the full stream length.

### `data.manifest_raw`

**Source:** `package.json` byte stream

Kept source bytes for a parse failure, partial read, or truncation. The encoding field identifies their text representation.

### `data.manifest_raw_encoding`

**Source:** `package.json` byte stream

`utf-8` for valid UTF-8 source bytes, or `base64` for other bytes. Occurs with `manifest_raw`.

### `data.manifest_truncated`

**Source:** `package.json` byte stream

`true` when the full stream is larger than 8 MiB.

### `data.manifest_retained_bytes`

**Source:** `package.json` byte stream

Original bytes kept for a truncated manifest. This number excludes base64 expansion.

### `data.directory_identity`

**Source:** Opened directory `fstat`

Identity and timestamps from the opened directory. The nested table below names all fields.

The table uses the `data.directory_identity` prefix. When a record has this
object, the object has all these numeric keys. They do not use `null`. Their source is
`fstat` on the opened package or project directory.

### `data.evidence_partial`

**Source:** Module candidate processing

`true` when package or discovery evidence is not full. Package-slot links are always partial because the parser does not expand target packages.

### `data.symlink`

**Source:** Module candidate processing

`true` for a resolved package-slot link or an observed scope-container link.

### `data.symlink_target`

**Source:** Module candidate processing

Candidate link text. For early package-link failures, use `filesystem_observation.symlink_target` instead.

### `data.resolved_package_path`

**Source:** Module candidate processing

Safely resolved package directory. Only occurs after the parser opens a package-slot link target.

### `data.target_followed`

**Source:** Module candidate processing

`true` after the parser opens a package-slot link target. `false` for a blocked scope container. This does not show that the manifest read completed.

### `data.target_packages_unexpanded`

**Source:** Module candidate processing

`true` for every routed package-slot link, including failed access. The parser does not list target packages.

### `data.scope_packages_unexpanded`

**Source:** Module candidate processing

`true` when a non-directory scope container prevents child-package discovery.

### `data.observation_error`

**Source:** Shared walker

Partial metadata error reported by the shared walker.

### `data.open_error`

**Source:** Module candidate processing

Error from an attempt to open a candidate or project directory safely.

### `data.read_error`

**Source:** Module candidate processing

Error from manifest access or reading. A non-regular manifest also sets this field.

### `data.close_error`

**Source:** Module candidate processing

Error from closing the opened package or project handle.

### `data.directory_post_stat_error`

**Source:** Module candidate processing

The module could not check the opened directory after the manifest read.

### `data.candidate_post_stat_error`

**Source:** Module candidate processing

The module could not check the candidate after reading. The diagnostic keeps the path and OS error.

### `data.candidate_post_lstat_error`

**Source:** Module candidate processing

The module could not check the candidate without following links after reading. The diagnostic keeps the path and OS error.

### `data.symlink_post_lstat_error`

**Source:** Module candidate processing

The module could not check the candidate package link after reading. The diagnostic keeps the path and OS error.

### `data.symlink_post_readlink_error`

**Source:** Module candidate processing

The module could not read the package link text again. The diagnostic keeps the path and OS error.

### `data.non_regular_reason`

**Source:** Module candidate processing

Reason the candidate could not be used as a directory. A non-regular manifest instead sets `read_error`.

### `data.symlink_resolution_error`

**Source:** Module candidate processing

The module could not read, resolve, or safely validate a package-slot link.

### `data.parse_error`

**Source:** Module candidate processing

The kept full manifest was not valid JSON.

### `data.validation_errors`

**Source:** Module candidate processing

Source `name` or `version` was not a non-empty string. Kangal keeps parsed source keys in `data.manifest`.

Candidates with invalid source name or version.

### `data.installed_by_lookup_error`

**Source:** Module candidate processing

Parent attribution diagnostic. The child is partial. If a valid parent name is not available, `installed_by` uses the path-derived name.

### `data.integrity_error`

**Source:** Module candidate processing

Candidate, target, or manifest identity changed before or during reading.

### `data.integrity_issues`

**Source:** Module candidate processing

Individual integrity diagnostics for the candidate, target, or manifest.

### `data.directory_identity.device`

**Source:** `stat.st_dev`

Device identity for the opened directory.

### `data.directory_identity.inode`

**Source:** `stat.st_ino`

Inode identity on that device.

### `data.directory_identity.generation`

**Source:** `stat.st_gen`

Stat generation. This is not the bulk write-generation counter.

### `data.directory_identity.mode`

**Source:** `stat.st_mode`

Full POSIX type and permission bits. This is not the Go entry-type mask.

### `data.directory_identity.link_count`

**Source:** `stat.st_nlink`

Native stat link count. Can differ from a bulk directory count.

### `data.directory_identity.uid`

**Source:** `stat.st_uid`

Numeric owner ID.

### `data.directory_identity.gid`

**Source:** `stat.st_gid`

Numeric group ID.

### `data.directory_identity.size`

**Source:** `stat.st_size`

Logical byte size.

### `data.directory_identity.flags`

**Source:** `stat.st_flags`

Darwin file flags.

### `data.directory_identity.atime_sec`

**Source:** `unix.Stat_t.Atim.Sec`

Access time as Unix seconds.

### `data.directory_identity.atime_nsec`

**Source:** `unix.Stat_t.Atim.Nsec`

Access time as nanoseconds.

### `data.directory_identity.mtime_sec`

**Source:** `unix.Stat_t.Mtim.Sec`

Modification time as Unix seconds.

### `data.directory_identity.mtime_nsec`

**Source:** `unix.Stat_t.Mtim.Nsec`

Modification time as nanoseconds.

### `data.directory_identity.ctime_sec`

**Source:** `unix.Stat_t.Ctim.Sec`

Metadata-change time as Unix seconds.

### `data.directory_identity.ctime_nsec`

**Source:** `unix.Stat_t.Ctim.Nsec`

Metadata-change time as nanoseconds.

### `data.directory_identity.btime_sec`

**Source:** `unix.Stat_t.Btim.Sec`

Birth time as Unix seconds.

### `data.directory_identity.btime_nsec`

**Source:** `unix.Stat_t.Btim.Nsec`

Birth time as nanoseconds.

### `username`

**Source:** Derived — filesystem ownership

Records from an opened package or project directory use its owner UID for
system account lookup. If lookup fails, the username is the decimal UID.
This rule also applies after a later manifest-read or parse error.
Placeholder records use the observed UID as a decimal string. If UID metadata
is not available, their username is an empty string. Directory ownership
does not prove who ran npm. Status records use an empty username string.

### `event_time`

**Source:** Derived — available filesystem timestamps or module clock

For package records, this is the event timestamp in UTC RFC3339Nano. The module uses the
explicit birth-time availability flag, not the timestamp value. Thus, a
returned zero is the Unix epoch. If birth time is unavailable, it uses an
available modification time and then collection time. Directory timestamps are
approximate and can change after a clean install, reinstall, copy, or move. Use
them for relative sequence analysis, not as exact installation times.

For `collection_status`, `event_time` is the status emission time.

### `event_time_desc`

**Source:** Derived

Label that describes `event_time`. A successfully opened package or project
directory reports directory creation time or directory modification time. A
placeholder record reports observed filesystem entry creation time or observed
filesystem entry modification time. This neutral label does not claim that the
observed entry is a directory. The label reports collection time when no
filesystem timestamp is available. On `collection_status`, the label is
`collection completion time`.

### `data.name`

**Source:** package.json - `name`

Source package name. A non-empty string is required for package validation;
Kangal keeps other values in the output with `validation_errors`.

### `data.version`

**Source:** package.json - `version`

Source package version. A non-empty string is required for package validation;
Kangal keeps other values in the output with `validation_errors`.

### `data.path_installed`

**Source:** Derived — filesystem path

Absolute installation path of the package directory. For a local
`node_modules` anchor, this field keeps the anchor path until the module opens
and identifies the parent project. After that point, this field uses the project path even if a later manifest
operation fails. The anchor path stays in `data.node_modules_path`. This field
identifies the evidence path. It does not prove package installation.

### `data.dir_created`

**Source:** Derived — directory creation time (birth time)

Directory birth time from the safely observed package or project directory,
emitted as UTC RFC3339Nano. It often correlates with package installation, but
`npm ci`, reinstall, copy, or move operations can reset it. When the filesystem
returns a zero timestamp through the opened Darwin descriptor, it remains the
valid Unix epoch value rather than being treated as unavailable.

### `data.dir_modified`

**Source:** Derived — directory modification time

Directory modification time from the safely observed package or project
directory, emitted as UTC RFC3339Nano. Package rebuilds, updates, and other
directory changes can update it, so it is less stable than `dir_created` as an
installation indicator.

### `data.is_dependency`

**Source:** Derived — candidate root and npm path structure

After the module opens a package or project directory, this field states whether
the candidate is structurally installed below another package or
project. It does not depend on a `dependencies` declaration.

### `data.installed_by`

**Source:** Derived — candidate root, npm path structure, and parent manifest

After the module opens a package or project directory, this field identifies
its structural parent package or local project. The module resolves it
without depending on candidate order, using bounded context or a safe on-demand
parent-manifest read. The collection-scoped cache holds at most 1,024 entries,
and each decoded parent name can use at most 4 KiB. A larger name remains
complete in the parent record's `data.manifest`. The child uses the parent name
derived from its path and reports `installed_by_lookup_error`. `installed_by` is
empty for top-level global packages.

### `data.dependencies`

**Source:** package.json - `dependencies`

The complete source `dependencies` value from `package.json`. It describes the
declared set and is not a discovery allow-list. Hoisting and undeclared on-disk
entries can make it differ from the installed structure.[^npm-dependencies]

### `data.devDependencies`

**Source:** package.json - `devDependencies`

The complete source `devDependencies` value from `package.json`.

### `data.author`

**Source:** package.json - `author`

Source author value. Npm supports author text or an object. Kangal keeps
other JSON types too.[^npm-package-json]

### `data.description`

**Source:** package.json - `description`

Source package description. Kangal keeps the source value without a type check.

### `data.license`

**Source:** package.json - `license`

Source licence value. Npm uses this field for licence information. Kangal
keeps the source value without a type check.[^npm-package-json]

### `data.main`

**Source:** package.json - `main`

Source package entry point, for example `index.js`. Kangal keeps the source
value without a type check.[^npm-package-json]

### `data.repository`

**Source:** package.json - `repository`

Source repository value. Npm supports repository text or an object. Kangal
keeps other JSON types too.[^npm-package-json]

### `data.scripts`

**Source:** package.json - `scripts`

Source `scripts` value from `package.json`. It can describe commands such as
`test`, `build`, and `start`. The parser keeps the source JSON value without
enforcing an object or string values.

### `data.files`

**Source:** package.json - `files`

Source files value. Npm uses an array of file patterns. Kangal keeps other
JSON types too.[^npm-package-json]

### `data.directories`

**Source:** package.json - `directories`

Source directory hints. Kangal keeps the source value without a type check.

### `data.source_type`

**Source:** Module candidate processing

`collection_status` identifies the terminal record source.

### `data.source_roots`

**Source:** Shared provider summary

Sorted roots used by the shared walk. `null` when no summary exists.

### `data.source_entries`

**Source:** Shared provider summary

Entries observed by the shared provider.

### `data.source_directories`

**Source:** Shared provider summary

Directories observed by the shared provider.

### `data.routed_candidates`

**Source:** npm route summary

Candidates sent to the npm route.

### `data.pruned_directories`

**Source:** npm route summary

Directory boundaries pruned by the npm route.

### `data.symlinks_not_followed`

**Source:** npm route summary

Reachable links the provider did not enter, including links outside package slots.

### `data.source_issue_count`

**Source:** npm route summary

Total source issues, including details excluded from the sample.

### `data.source_issues`

**Source:** npm route summary

Up to 256 issue objects. Non-symlink failures have priority over routine symlink details.

### `data.source_issues_truncated`

**Source:** npm route summary

`true` when the issue count exceeds the kept issue sample.

### `data.queue_capacity`

**Source:** Shared provider summary

Maximum number of pending npm candidates.

### `data.backpressure_events`

**Source:** npm route summary

Times the route waited for its full queue.

### `data.backpressure_duration_ms`

**Source:** npm route summary

Total queue wait time in milliseconds.

### `data.prepare_error`

**Source:** Shared provider summary

Provider preparation error, or an empty string.

### `data.walk_error`

**Source:** Shared provider summary

Fatal walk error, or an empty string.

### `data.acquisition_error`

**Source:** Module candidate processing

Filesystem-handle acquisition error, or an empty string.

### `data.candidates_processed`

**Source:** Module candidate processing

Candidates inspected by this module.

### `data.evidence_records`

**Source:** Module candidate processing

Candidate evidence records sent to output without a callback error, including partial records.

### `data.package_records`

**Source:** Module candidate processing

Manifests decoded with non-empty string name and version. This includes valid local project manifests.

### `data.anchor_records`

**Source:** Module candidate processing

Candidates with a local anchor discovery role.

### `data.scope_container_records`

**Source:** Module candidate processing

Direct scope entries that could not be expanded because they were not directories.

### `data.unexpanded_package_link_records`

**Source:** Module candidate processing

Routed package-slot links. The parser does not list target packages, even if target-manifest access succeeds.

### `data.partial_records`

**Source:** Module candidate processing

Candidates with partial evidence.

### `data.observation_errors`

**Source:** Module candidate processing

Candidates with shared-observation errors.

### `data.symlink_records`

**Source:** Module candidate processing

Candidates observed as symlinks.

### `data.non_regular_records`

**Source:** Module candidate processing

Candidates that could not be used as directories.

### `data.open_errors`

**Source:** Module candidate processing

Candidates with directory-open errors.

### `data.read_errors`

**Source:** Module candidate processing

Candidates with manifest-read errors.

### `data.parse_errors`

**Source:** Module candidate processing

Candidates with manifest JSON errors.

### `data.integrity_errors`

**Source:** Module candidate processing

Candidates with an integrity diagnostic.

### `data.truncated_manifests`

**Source:** Module candidate processing

Manifests larger than the 8 MiB kept-content limit.

### `data.installed_by_lookup_errors`

**Source:** Module candidate processing

Child records with parent-attribution errors, including cache hits. This is not a count of unique parents or reads.

### `data.partial`

**Source:** Module candidate processing

`true` when discovery, coverage, or parser evidence is not full. Expected provider no-follow issues alone do not set it. Package-slot links do.

### `data.source_issues[].kind`

**Source:** Shared provider issue

Failure class, including `root_discovery`, `walk`, `stat`, `readlink`, or `symlink_not_followed`.

### `data.source_issues[].path`

**Source:** Shared provider issue

Affected path. Can be empty for a provider-wide failure.

### `data.source_issues[].error`

**Source:** Shared provider issue

Source diagnostic text.

## Example output

This example shows the output structure. No live provenance record is available for this example.
A live `collection_status` record from the same run is not available.
The status example is missing.

```json
{
  "module": "npm_packages",
  "category": "packages",
  "collection_id": "incident-2026-09-14",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-09-14T10:15:30.123456Z",
  "event_time": "2025-01-02T14:13:03.266275358Z",
  "event_time_desc": "directory creation time",
  "source_path": "/opt/homebrew/lib/node_modules/npm/node_modules/yallist",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "package",
    "discovery_role": "package_directory",
    "filesystem_observation": {
      "root": "/opt/homebrew/lib/node_modules",
      "path": "/opt/homebrew/lib/node_modules/npm/node_modules/yallist",
      "name": "yallist",
      "entry_type": "d---------",
      "entry_type_raw": 2147483648,
      "interests": ["npm_manifests"],
      "symlink_target": null,
      "observation_error": null,
      "metadata": {
        "source": "getattrlistbulk",
        "device": 16777234,
        "inode": 48151623,
        "stat_generation": null,
        "write_generation": 41,
        "object_type": 2,
        "access_mask": 493,
        "mode": 16877,
        "link_count": 1,
        "uid": 501,
        "gid": 20,
        "logical_size": 192,
        "flags": 0,
        "atime_sec": 1735827183,
        "atime_nsec": 266275358,
        "atime_formatted": "2025-01-02T14:13:03.266275358Z",
        "mtime_sec": 1735827183,
        "mtime_nsec": 266721398,
        "mtime_formatted": "2025-01-02T14:13:03.266721398Z",
        "ctime_sec": 1735827183,
        "ctime_nsec": 266721398,
        "ctime_formatted": "2025-01-02T14:13:03.266721398Z",
        "btime_sec": 1735827183,
        "btime_nsec": 266275358,
        "btime_formatted": "2025-01-02T14:13:03.266275358Z"
      }
    },
    "path_installed": "/opt/homebrew/lib/node_modules/npm/node_modules/yallist",
    "manifest_path": "/opt/homebrew/lib/node_modules/npm/node_modules/yallist/package.json",
    "manifest_bytes": 812,
    "manifest_sha1": "0123456789abcdef0123456789abcdef01234567",
    "directory_identity": {
      "device": 16777234,
      "inode": 48151623,
      "generation": 0,
      "mode": 16877,
      "link_count": 3,
      "uid": 501,
      "gid": 20,
      "size": 192,
      "flags": 0,
      "atime_sec": 1735827183,
      "atime_nsec": 266275358,
      "mtime_sec": 1735827183,
      "mtime_nsec": 266721398,
      "ctime_sec": 1735827183,
      "ctime_nsec": 266721398,
      "btime_sec": 1735827183,
      "btime_nsec": 266275358
    },
    "dir_created": "2025-01-02T14:13:03.266275358Z",
    "dir_modified": "2025-01-02T14:13:03.266721398Z",
    "is_dependency": true,
    "installed_by": "npm",
    "evidence_partial": false,
    "manifest": {
      "author": "Isaac Z. Schlueter <i@izs.me> (http://blog.izs.me/)",
      "dependencies": {},
      "description": "Yet Another Linked List",
      "devDependencies": {
        "tap": "^12.1.0"
      },
      "directories": {
        "test": "test"
      },
      "files": [
        "yallist.js",
        "iterator.js"
      ],
      "license": "ISC",
      "main": "yallist.js",
      "name": "yallist",
      "repository": {
        "type": "git",
        "url": "git+https://github.com/isaacs/yallist.git"
      },
      "scripts": {
        "postpublish": "git push origin --all; git push origin --tags",
        "postversion": "npm publish",
        "preversion": "npm test",
        "test": "tap test/*.js --100"
      },
      "version": "4.0.0"
    },
    "author": "Isaac Z. Schlueter <i@izs.me> (http://blog.izs.me/)",
    "dependencies": {},
    "description": "Yet Another Linked List",
    "devDependencies": {
      "tap": "^12.1.0"
    },
    "directories": {
      "test": "test"
    },
    "files": [
      "yallist.js",
      "iterator.js"
    ],
    "license": "ISC",
    "main": "yallist.js",
    "name": "yallist",
    "repository": {
      "type": "git",
      "url": "git+https://github.com/isaacs/yallist.git"
    },
    "scripts": {
      "postpublish": "git push origin --all; git push origin --tags",
      "postversion": "npm publish",
      "preversion": "npm test",
      "test": "tap test/*.js --100"
    },
    "version": "4.0.0"
  }
}
```

## References

[^npm-folders]: [npm Docs: Folders](https://docs.npmjs.com/files/folders/) — local, global, scoped, and nested `node_modules` layout.
[^npm-package-json]: [npm Docs: `package.json`](https://docs.npmjs.com/files/package.json/) — manifest fields and their semantics.
[^npm-dependencies]: [npm Docs: Specifying dependencies and devDependencies](https://docs.npmjs.com/specifying-dependencies-and-devdependencies-in-a-package-json-file/)
[^pnpm-layout]: [pnpm Docs: Symlinked `node_modules` structure](https://pnpm.io/symlinked-node-modules-structure)
[^nvm-global]: [nvm README](https://github.com/nvm-sh/nvm) — NVM global package roots below version-specific Node directories.
[^apple-getattrlistbulk]: [Apple XNU: `getattrlistbulk(2)`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlistbulk.2)
