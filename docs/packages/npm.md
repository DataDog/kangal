# npm packages

**Category**: Packages<br>
**Evidence type**: Shared filesystem candidates + JSON (`package.json`)<br>
**Default paths**: `$(npm root -g)`, `/usr/local/lib/node_modules`, `/opt/homebrew/lib/node_modules`, `/usr/lib/node_modules`, `~/.nvm/versions/node/*/lib/node_modules`, and local project `node_modules` directories<br>
**Source code**: `internal/modules/packages/npm.go`<br>
**Last updated**: 2026-11-25

## Description

### Evidence context

Installed npm package artifacts contain package names, versions, paths and manifest data. Directory ownership does not prove who installed a package, and directory times do not give an exact installation time.

### What Kangal collects

Kangal collects package candidates from global roots and structural `node_modules` paths, including nested packages. It also collects the package directories and the dependency links in a pnpm virtual store (`node_modules/.pnpm`). It can read manifests through package-slot symlinks without walking their target subtrees.[^pnpm-layout] Manifest dependency lists do not limit discovery.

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
partial. The source reads each admitted root with Darwin
`getattrlistbulk(2)`[^apple-getattrlistbulk]. It uses four directory readers,
each with a 64 KiB buffer. It caches up to 16 parent directory descriptors. A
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
provider uses a real scope directory only for traversal. A direct `@scope`
entry can be a symlink, file, or other non-directory. Then the provider routes
that scope container once, but does not enter or resolve it. The child package names are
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
Within an installed package, the walker prunes `.bin` and unrelated package content. It descends only
where npm layout can lead to another structural package slot.

The walker and the module accept `node_modules` and `.pnpm` in any letter case,
for example `Node_Modules` or `.PNPM`. The default macOS volume ignores letter
case, so npm and Node use these directories as the usual layout. The records
keep the names on the disk. On a volume that does not ignore letter case, the
walker also routes such a directory. This can give extra records, but it does
not lose evidence.

The pnpm virtual store is the `.pnpm` directory directly below a
`node_modules` directory.[^pnpm-layout] It holds the packages of one project.
The pnpm global store is a different directory. It holds the package files
that pnpm links into each virtual store, and it has no `node_modules`
layout.[^pnpm-store] This module does not collect the global store. In this
page, "store" means the virtual store.

The walker enters `.pnpm/<entry>/node_modules` and the hoisted
`.pnpm/node_modules` in the store. A store entry name is
`<name>@<version>`, for example `left-pad@1.3.0` or `@scope+tool@1.0.0`. An
entry name can also have a peer-dependency suffix, for example
`b@1.0.0_c@2.0.0`. The suffix format can change between pnpm
versions.[^pnpm-peers] The package slots in these directories are normal
candidates. The walker prunes all other store content, for example
`.pnpm/lock.yaml` and hidden directories in the store.

Interest policies remain separate. When `ide_automation` and `npm_packages` run
together, the IDE rule can prune `node_modules` from the IDE route while the npm
rule keeps that subtree open. Both modules receive their candidates during the
same source run.

### Manifest reading and package classification

The shared provider supplies directory metadata only. For a normal directory
package slot, the module opens the directory without following a link and reads
its `package.json` relative to that directory. For a local `node_modules`
anchor, it opens the parent project directory and reads the sibling project manifest. It
checks stable device and inode identity before it trusts the candidate. It reads
the manifest with a 64 KiB buffer and retains at most 8 MiB. It computes
lowercase SHA-1 across the complete byte stream and checks the open descriptors
again after the read.

A package manager can represent a package slot as a symlink. The shared walker
keeps the original link and never enters it. The npm parser can explicitly
resolve this one link type because it is part of the installed-package layout.
It tries to validate the resolved package and read that package's manifest
through the same safe, bounded flow. It does not enumerate the target subtree
or a nested `node_modules` below that target. Thus, packages reachable only
through the link target are not collected through this path. The link record
sets `target_packages_unexpanded=true` and `evidence_partial=true`, whether or
not target or manifest access succeeds. The output keeps the original candidate
path, link text, complete walker observation, and available resolved-target
evidence. An unsafe or unavailable target adds its specific diagnostic; it is
not silently skipped.

A link into a pnpm store is different when the walker collects the target. The
resolved target must be a package directory in `.pnpm/<entry>/node_modules`.
The store must be in the same walk root. The link must be in the project that
owns the store, or in a project below it, for example a workspace package.
Each directory from the `node_modules` directory that holds the store down to
the parent of the target must open for reading. The target must be a real
directory.

The walker then collects the target and its dependencies from the store. The
link record sets `target_pnpm_store_path` to the store. It does not set
`target_packages_unexpanded` or `evidence_partial`. A link into a different
project's store stays partial.

In the store, pnpm puts the dependencies of a package next to it as links to
other store entries.[^pnpm-layout] These links show which store package uses
which store package. For example, the link
`.pnpm/left-pad@1.3.0/node_modules/dep` shows that `left-pad@1.3.0` uses `dep`.
When such a link resolves to a package directory of the same store, the module
writes a compact store link record with `discovery_role="pnpm_store_link"`. The
walker collects the target directory as its own candidate, so the compact record
does not read the target manifest and is not partial.

The walker does not follow links, and it must list each directory above the
target. The module reads the link again with `lstat` and `readlink`. The new
values must agree with the walker observation. The module then follows the new link text one component at a time from the
directory of the link, as the kernel does. When the link text goes through a
symlink, the link does not get a compact record. This rule applies even if the
text without its `..` components names a store package.

A target slot named `node_modules` in any letter case, for example
`Node_Modules`, is not a package slot. It is a nested `node_modules` directory.
Such a link does not get a compact record, and a project link to it stays
partial. Kangal does not compare other names in the link text with the names on
the disk. Thus, `resolved_package_path` can have a letter case that is
different from the name on the disk.

Any other store link gets a package-slot link record with
`pnpm_store_link_retained=true`. Examples are:

- a link to a workspace package;
- a link through a linked store entry or a hidden link;
- a dangling link;
- a link with an observation error;
- a link that changed after the walk.

A non-directory direct `@scope` entry is different from a package-slot link.
The npm parser does not open or resolve it. It emits one durable partial record
with `discovery_role="scope_container"`, `target_followed=false`, and
`scope_packages_unexpanded=true`. The record keeps the complete walker
observation and the link text when the scope container is a symlink. It cannot
name packages below the blocked container.

A local `node_modules` anchor can be a symlink. For example, a build tool or
an application can link it to a directory in a different location. Kangal does
not follow this link. Thus, the packages behind the link are not collected, by
design. The record sets `anchor_link_not_followed=true` and
`target_followed=false`. It is not partial, also when the link is dangling.

The module opens the project directory that holds the link. It reads the link
again with `lstat` and `readlink`, relative to that directory. The new values
must agree with the walker observation. The record keeps the new link text in
`symlink_target`. The module reads the sibling project manifest, as for a
normal anchor.

The module then resolves the link text one time, as the kernel does, and does
an `lstat` of the result. It does not open or list the target. The record gets
`resolved_node_modules_path`, `target_exists=true` and `target_file`. A
dangling link gives `target_exists=false`. Any other resolution failure gives
`target_resolution_error`. This error does not set `evidence_partial`, because
the target only describes the link.

A package slot can also hold a file or another entry that is not a directory
or a symlink, for example `node_modules/notes.txt`. Node can load such a file
with `require`, but it is not a package. The module does not read the file and
writes no `package` record for it. It writes an `excluded_entry` record with
the path, the reason and the complete walker observation. A direct `@scope`
entry that is not a directory is a blocked scope container, as described
above. An entry with an observation error keeps its partial `package` record.

The module puts the complete parsed object in `data.manifest`. It also mirrors
non-conflicting manifest keys at the `data` top level for compatibility.
Collector-owned top-level keys always win. Thus, a manifest key such as
`filesystem_observation` or `file` remains available in `data.manifest` (for
example `data.manifest.file`) but cannot replace the collector's evidence or
file metadata object. If the collector has no value for a reserved
diagnostic key, the module does not mirror the source value under that name.

If a present manifest is too large for the retained
buffer, its complete byte length and SHA-1 remain available. The module does
not parse an incomplete JSON prefix. Unreadable, non-regular, linked,
changed, or truncated manifests produce partial records with the
available raw and metadata evidence. A malformed manifest keeps its full raw
bytes, so the parse failure alone does not make the record partial.

A directory without `package.json` sets `manifest_absent=true`. This occurs
only when the open of `package.json` fails because the file does not exist. The
record keeps the directory evidence, so it is not partial. Other open failures
are read errors and make the record partial.

npm requires `name` and `version` only for a package that is published.[^npm-name-version]
A private project can omit them. When `name` or `version` is not a non-empty
string, the record sets `missing_identity_fields`. The record keeps the full
parsed manifest, so it is not partial.

When retained manifest bytes are valid UTF-8, `manifest_raw` contains readable
text and `manifest_raw_encoding` is `utf-8`. When they are not valid UTF-8,
`manifest_raw` contains base64 and the encoding field is `base64`. When
present, `manifest_retained_bytes` counts the original retained bytes, not the
length of their text or base64 representation.

Package and dependency classification comes from the candidate root and npm
path structure. It does not depend on candidate arrival order. The
`installed_by` value uses bounded parser context or a safe on-demand read of the
parent manifest. The parser keeps at most 1,024 parent-name cache entries. A
decoded parent name can use at most 4 KiB in that attribution cache. If it is
larger, the parent record still keeps the complete source value in
`data.manifest`. A child record uses the path-derived parent name, adds
`installed_by_lookup_error`. The cache reuses both
successful attribution and diagnostics without another parent read until an
entry is replaced or evicted. The parent attribution is enrichment, so a
diagnostic does not make the child partial. The module does not keep a complete package graph, wait
for the walk to finish, or perform a private recursive scan.

A local project does not need a `name` or a `package.json`. When the parent is
a project without a non-empty string `name`, or without `package.json`, the
child uses the project directory name with no `installed_by_lookup_error`. The
project record keeps `missing_identity_fields` or `manifest_absent`. Thus,
`installed_by_lookup_failed_count` counts only lookups that failed.

For a package directory in a pnpm store, `is_dependency` is `true` and
`installed_by` is the name of the project that owns the store. The store links
next to a store package show which store packages use it. The top-level links
of a project show its direct dependencies. A store directly below a global root
gives `is_dependency=false` and an empty `installed_by`.

Every candidate evidence record includes the complete shared observation at
`data.filesystem_observation`. It contains the root, unresolved candidate path,
entry type, matched interests, link text, observation error, and all standard
walker metadata. Every supported metadata key is present. `null` means the
filesystem did not return the value; numeric zero remains a valid value.

## Record kinds

### `package`

Each candidate produces one `package` record, except a non-directory entry in
a package slot (`excluded_entry`). The `discovery_role` identifies
a package slot, a local project anchor or a blocked scope container. It also
identifies a pnpm store link to a package directory of the same store.

### `excluded_entry`

An `excluded_entry` record describes an entry that the module did not collect by design. It has the `data.path` and `data.reason` keys that the [status record](../output/status-record.md) page defines for `excluded_entry`. It uses the status envelope and `collection_time (excluded entry)`. It does not make the status partial. The record has one of two types:

- A directory that macOS protects. The shared walker did not enter it. `source_path` is its path. The record also has `data.uf_datavault`, `data.read_error` and `data.filesystem_observation`, the walker observation of the directory. It has `data.uf_datavault_error` only when the walker did not observe the file flags. See [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects).
- A file or other non-directory entry in a package slot. It is not a package. The record has the complete walker observation in `data.filesystem_observation`. The reason is `entry in a package slot is not a directory; it is not a package`. `non_directory_slot_entries_excluded` counts these records.

### `collection_error`

One failed stage of the filesystem stream of this module. `data.source` is `filesystem`. `data.error` starts with the stage. `acquire:` shows that the module cannot get its filesystem stream. `consume:` shows that the stream stops with an unexpected error. The same text is in `source_errors["filesystem"]` of the status record.

A prepare or walk failure of the shared walker has no `collection_error` record. The shared walker owns that failure. The status record has it in `source_errors["filesystem"]`, with the `prepare:` or `walk:` prefix, and `partial` is `true`.

### `collection_status`

The module writes the standard [status record](../output/status-record.md) as its last record.

This module adds:

- The shared walker fields: `source_roots`, `source_entries`, `source_directories`, `routed_candidates`, `pruned_directories`, `symlinks_excluded`, `mount_boundaries_not_descended`, `firmlink_duplicates_not_descended`, `queue_capacity`, `backpressure_events` and `backpressure_duration_ms`. The source counters describe the one shared walk. The route counters describe this module.
- `data_vaults_excluded` and `protected_by_macos_excluded`: the directories that macOS protects and that the walker did not enter. Each path has one `excluded_entry` record, counts one time in its counter and in `source_issue_count`, and can be in the `source_issues` sample. They do not set `partial`. See [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects).
- `candidates_count`: candidates that the module inspected. Each candidate gives one `package` record or one `excluded_entry` record. When collection completes, this value is equal to `evidence_emitted` plus `non_directory_slot_entries_excluded`.
- `evidence_emitted`: `package` records written, partial records included.
- `packages_emitted`: records with a parsed manifest. Local project manifests and manifests with missing identity fields are included.
- `anchors_emitted`: candidates with the local anchor discovery role.
- `anchor_link_targets_excluded`: local `node_modules` anchors that are symlinks. Kangal does not follow these links, so this counter does not set `partial`.
- `anchor_link_resolution_failed_count`: symlinked `node_modules` anchors with `target_resolution_error`. The target only describes the link, so this count does not set `partial`.
- `non_directory_slot_entries_excluded`: `excluded_entry` records for files and other non-directory entries in a package slot. This counter does not set `partial`.
- `scope_containers_emitted`: direct scope entries that are not directories. The module does not expand them.
- `unexpanded_package_links_emitted`: package-slot links whose target packages are not collected. The parser does not list the target packages, also when it can read the target manifest.
- `symlinks_emitted`: candidates observed as symlinks.
- `non_regular_emitted`: candidates that the module cannot use as directories, for example a blocked scope container.
- `observation_errors`: candidates with a shared-observation error.
- `open_errors`: candidates with a directory-open error.
- `read_errors`: candidates with a manifest-read or close error. An absent `package.json` is not a read error.
- `manifest_unparsed_count`: manifests that are not valid JSON. The full raw manifest is in `manifest_raw`, so this count does not make the status partial.
- `manifests_missing_identity_count`: parsed manifests without a non-empty string `name` or `version`. The manifest is kept, so this count does not make the status partial.
- `manifests_absent_count`: package or project directories without `package.json`. This count does not make the status partial.
- `integrity_errors`: candidates with an integrity diagnostic.
- `truncated_manifests_skipped`: manifests larger than the 8 MiB retained-content limit.
- `installed_by_lookup_failed_count`: child records with a parent-attribution error, cache hits included. This is not a count of unique parents or reads. The attribution is enrichment, so this counter does not set `partial`.
- `pnpm_store_packages_emitted`: records of package slots in a pnpm store that are not links, placeholder records included.
- `pnpm_store_package_links_emitted`: package-slot links whose target is a package directory in a pnpm store that the walker collects. These links are not partial.
- `pnpm_store_links_emitted`: compact store link records. Each is a link in a pnpm store to a package directory of the same store. These records are not partial.
- `pnpm_store_retained_links_emitted`: links in a pnpm store that do not get a compact store link record. Each has a package-slot link record.

Scope containers, package-slot links and non-regular entries are coverage boundaries by design. Each such record has `evidence_partial: true`, because the packages below it are not in the output. A link into a collected pnpm store and a compact store link record are not coverage boundaries. A symlinked `node_modules` anchor and an excluded non-directory entry are out of scope by design. They are not partial. A record with `evidence_partial: true` makes the status partial. Expected provider no-follow issues alone do not make the status partial.

## Data formatting

Package timestamps use UTC RFC3339Nano. The `event_time` field uses available
birth time, then modification time, then collection time. Diagnostic records
use collection time. An available zero filesystem timestamp means the Unix
epoch.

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


fields are grouped where they share one lifecycle. The `data.name` and similar
source-field sections describe compatibility mirrors. `data.manifest` is the
full source object. Kangal keeps other source keys verbatim in this object.
Kangal also keeps non-conflicting keys verbatim at the `data` top level.
Each source mirror is omitted when its key is missing from the source.
A source value can be `null`. The parser does not enforce the npm schema.

Every record kind has these envelope fields. Each section gives the value for
each record kind.

### `source_path`

**Source:** Derived — package or project directory

Absolute path for the package or project evidence. A local anchor keeps its
candidate path until the module safely opens and identifies the parent project.
Then this field uses the parent project path, including records with later
manifest-read or parse errors. The candidate anchor path stays in
`data.filesystem_observation.path` and `data.node_modules_path`.

For a package-slot symlink or blocked scope container, this field keeps the
candidate slot path. It does not use the resolved target path. On an
`excluded_entry` record, it is the path of the excluded entry. Status records
have no source path. JSON omits `source_path` when empty.

### `data.filesystem_observation`

**Source:** Shared Darwin filesystem provider

Every package record and every `excluded_entry` record has this object.
The object has all observation keys.
`metadata` is the [file metadata object](../output/record-schema.md#file-metadata-object).
The [timeline field reference](../filesystem/filesystem_timeline.md#datafilesystem_observationmetadata)
explains the walker values.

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

### `data.filesystem_observation.metadata_source`

**Source:** Shared walker

The walker mechanism that observed the metadata, for example `getattrlistbulk`, `getattrlistbulk+fstatat` or `fstat`. `null` when the walker has no metadata. See the [timeline field reference](../filesystem/filesystem_timeline.md#datafilesystem_observationmetadata_source).

### `data.filesystem_observation.metadata`

**Source:** Shared walker

The [file metadata object](../output/record-schema.md#file-metadata-object) of the entry, with source `walker`. `data.filesystem_observation.metadata_source` names the walker mechanism.

### `data.manifest_sha1`

**Source:** Derived — full `package.json` byte stream

Lowercase SHA-1 over the complete manifest stream. It remains a whole-file
value when retained content reaches the parser's memory limit. SHA-1 is
correlation evidence, not proof of authenticity. The key is omitted if the
read did not reach end-of-file.

### `data.record_kind`

**Source:** Module candidate processing

`package` for each candidate evidence record.

`excluded_entry` identifies a protected directory or a non-directory entry in a package slot.
`collection_error` and `collection_status` identify the diagnostic records.

Every package record has `record_kind`, `discovery_role`, `path_installed`,
`filesystem_observation`, and `evidence_partial`. Other fields occur only
when the applicable operation supplies them. Missing optional keys are omitted,
not set to `null`, except that a source JSON `null` gives `manifest: null`.
An opened directory supplies `file`. Placeholder records omit it; their
walker metadata is in `filesystem_observation.metadata`.

**package conditions**

A candidate can produce partial evidence for these conditions:

- the walker observation is incomplete;
- a package-slot link target subtree is not expanded, and the target is not in a collected pnpm store;
- a package-slot link is unsafe;
- a `node_modules` anchor is a file or another entry that is not a directory or a symlink;
- a direct scope container cannot be expanded;
- the package or manifest cannot be opened safely;
- the manifest changes during collection;
- the read fails, for a reason other than an absent `package.json`; or
- the manifest exceeds the 8 MiB retained-content limit.

A parent-attribution diagnostic does not make a record partial. Examples are a
parent name larger than the 4 KiB attribution limit, and a parent read, parse
or integrity failure. The record adds `installed_by_lookup_error`.

The record keeps the complete walker observation, the original path and the
available raw or parsed data. It also keeps the applicable diagnostic. It keeps
the whole-stream SHA-1 when the read completes. A truncated JSON prefix is not parsed as a complete
manifest. Invalid UTF-8 retained bytes use base64 so JSON output does not
replace or lose the original byte values.

A blocked scope-container record has no manifest or child package names. It
sets `evidence_partial=true` and `scope_packages_unexpanded=true`. This is a
visible coverage boundary, not an empty scope.

A package-slot link record can contain a complete target manifest, but it still
sets `evidence_partial=true` and `target_packages_unexpanded=true`. The module
does not list nested package names below the link target. This is a second
explicit coverage boundary. A link into a collected pnpm store sets
`target_pnpm_store_path` and is not partial. A compact store link record is
not partial. A symlinked `node_modules` anchor sets
`anchor_link_not_followed=true` and is not partial.

**collection_status conditions**

Cancellation and a failed source stage still write the status record. Only an
output failure stops collection without status. Without status, full coverage
is not known. Previously emitted records contain evidence. Use this status to
distinguish a clean empty result from incomplete discovery or parsing.

### `data.discovery_role`

**Source:** Module candidate processing

`package_directory`, `local_node_modules_anchor`, `scope_container`, or `pnpm_store_link` identifies the candidate role. `pnpm_store_link` is the compact record of a link in a pnpm store to a package directory of the same store. That record has no manifest fields, `is_dependency` or `installed_by`.

### `data.manifest`

**Source:** Decoded `package.json`

Full decoded source object. JSON `null` stays `null` and sets `missing_identity_fields`. Kangal keeps conflicting source keys inside this container.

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

### `data.evidence_partial`

**Source:** Module candidate processing

`true` when package or discovery evidence is not full. Package-slot links are partial because the parser does not expand target packages. A link into a collected pnpm store, a compact store link record and a symlinked `node_modules` anchor are not partial.

### `data.symlink`

**Source:** Module candidate processing

`true` for a resolved package-slot link, a compact store link record, a symlinked `node_modules` anchor, or an observed scope-container link.

### `data.symlink_target`

**Source:** Module candidate processing

Candidate link text. For a package-slot link, a symlinked `node_modules` anchor and a compact store link record, the module reads it again with `readlink` and keeps the new text. A scope-container record keeps the walker text. For early package-link failures, use `filesystem_observation.symlink_target` instead.

### `data.resolved_package_path`

**Source:** Module candidate processing

Safely resolved package directory. Occurs after the parser opens a package-slot link target. On a compact store link record, it is the store package directory that the link text resolves to. The parser does not open that directory.

### `data.target_followed`

**Source:** Module candidate processing

`true` after the parser opens a package-slot link target. `false` for a blocked scope container, a compact store link record and a symlinked `node_modules` anchor. This does not show that the manifest read completed.

### `data.anchor_link_not_followed`

**Source:** Module candidate processing

`true` for a local `node_modules` anchor that is a symlink. Kangal does not follow the link, so the packages behind it are not in the output, by design. The record is not partial because of it.

### `data.resolved_node_modules_path`

**Source:** Module candidate processing

The absolute path that the link text of a symlinked `node_modules` anchor resolves to. The module resolves the text one time and does not open or list this path. It is present only when the target exists.

### `data.target_exists`

**Source:** Module candidate processing

On a symlinked `node_modules` anchor, the value is `true` when the link target exists and `false` when the link is dangling. When the resolution fails for a different reason, this field is not present, and `target_resolution_error` gives the reason.

### `data.target_file`

**Source:** `lstat` of the resolved target

The [file metadata object](../output/record-schema.md#file-metadata-object) of the target of a symlinked `node_modules` anchor, with source `lstat`. Its `path` is `resolved_node_modules_path`. It is present only when the target exists.

### `data.target_resolution_error`

**Source:** Module candidate processing

The module could not resolve the link text of a symlinked `node_modules` anchor, or could not do an `lstat` of the result. An example is a link loop. When the resolved target does not exist, the module sets `target_exists` to `false` and does not set this field. The target only describes the link, so this field does not set `evidence_partial`. `anchor_link_resolution_failed_count` in the status record counts these records.

### `data.target_packages_unexpanded`

**Source:** Module candidate processing

`true` for a routed package-slot link, including failed access. The parser does not list target packages. Not set for a link into a collected pnpm store.

### `data.target_pnpm_store_path`

**Source:** Module candidate processing

The pnpm store (`.pnpm` directory) that holds the resolved target of a package-slot link or of a compact store link record. The walker collects the packages in this store, so the link is not partial.

### `data.pnpm_store_path`

**Source:** Module candidate processing

The pnpm store (`.pnpm` directory) that holds this package slot. Occurs on package directories and links in a store.

### `data.pnpm_store_entry`

**Source:** Module candidate processing

The store entry that holds this package slot, for example `left-pad@1.3.0`. On a compact store link record, this is the entry that uses the linked package. Not set for the hoisted `.pnpm/node_modules`.

### `data.pnpm_store_link_retained`

**Source:** Module candidate processing

`true` for a link in a pnpm store that does not get a compact store link record. One of these conditions is true:

- the walker observation has an error or is incomplete;
- the link text does not resolve, through real directories only, to a package directory of the same store;
- a directory from the `node_modules` directory that holds the store down to the parent of the target does not open for reading;
- a new check of the link failed.

A link to a workspace package is an example. The record is a normal package-slot link record.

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

Error from manifest access or reading. A non-regular or linked manifest also sets this field. An absent `package.json` sets `manifest_absent` instead.

### `data.manifest_absent`

**Source:** Module candidate processing

`true` when the package or project directory has no `package.json`. The record keeps the directory evidence and is not partial.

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

The kept full manifest was not valid JSON. The full raw manifest is in `manifest_raw`, so this field alone does not set `evidence_partial`.

### `data.missing_identity_fields`

**Source:** Module candidate processing

The identity fields, `name` and/or `version`, that are not a non-empty string in the manifest. npm requires them only for a published package. Kangal keeps parsed source keys in `data.manifest`, so the record is not partial.

### `data.installed_by_lookup_error`

**Source:** Module candidate processing

Parent attribution diagnostic. The child is not partial because of it: the attribution is enrichment. If a valid parent name is not available, `installed_by` uses the path-derived name.

### `data.integrity_error`

**Source:** Module candidate processing

Candidate, target, or manifest identity changed before or during reading.

### `data.integrity_issues`

**Source:** Module candidate processing

Individual integrity diagnostics for the candidate, target, or manifest.

### `username`

**Source:** Derived — filesystem ownership

Records from an opened package or project directory use its owner UID for
system account lookup. If lookup fails, the username is the decimal UID.
This rule also applies after a later manifest-read or parse error.

Placeholder records and `excluded_entry` records use the observed UID of the
walker for the same lookup. If UID metadata is not available, their username
is an empty string. A compact store link record uses the owner UID of the link
for the same lookup. Directory ownership does not prove who ran npm. Status
records use an empty username string.

### `event_time`

**Source:** Derived — available filesystem timestamps or module clock

For package records, this is the event timestamp in UTC RFC3339Nano. The module uses the
explicit birth-time availability flag, not the timestamp value. Thus, a
returned zero is the Unix epoch. If birth time is unavailable, it uses an
available modification time and then collection time. Directory timestamps are
approximate and can change after a clean install, reinstall, copy, or move. Use
them for relative sequence analysis, not as exact installation times.

For `collection_error` and `excluded_entry`, `event_time` is collection time.

### `event_time_desc`

**Source:** Derived

Label that describes `event_time`. A successfully opened package or project
directory reports directory creation time or directory modification time. A
placeholder record reports observed filesystem entry creation time or observed
filesystem entry modification time. This neutral label does not claim that the
observed entry is a directory.

A compact store link record reports `pnpm store link creation time`, the birth
time of the link. When the link has no birth time, it reports
`pnpm store link modification time`. The label reports collection time when no
filesystem timestamp is available. On `collection_error`, the label is
`collection_time (source error)`. On `excluded_entry`, the label is
`collection_time (excluded entry)`.

### `data.name`

**Source:** package.json - `name`

Source package name. When it is not a non-empty string, Kangal keeps the value
and adds `name` to `missing_identity_fields`.

### `data.version`

**Source:** package.json - `version`

Source package version. When it is not a non-empty string, Kangal keeps the
value and adds `version` to `missing_identity_fields`.

### `data.path_installed`

**Source:** Derived — filesystem path

Absolute installation path of the package directory. For a local
`node_modules` anchor, this field keeps the anchor path until the module opens
and identifies the parent project. After that point, this field uses the project path even if a later manifest
operation fails. The anchor path stays in `data.node_modules_path`. This field
identifies the evidence path. It does not prove package installation.

### `data.file`

**Source:** Opened directory `fstat`, or the `lstat` of a store link

The [file metadata object](../output/record-schema.md#file-metadata-object) of the package or project directory that the module opened, or of the link on a compact store link record. Present after the module opens the directory, and on a compact store link record. The object of an opened directory has source `fstat`. For a package-slot link, the object describes the resolved target directory, and its `path` is `resolved_package_path`. For a local `node_modules` anchor, it describes the project directory.

On a compact store link record, the object is the `lstat` of the link itself (source `lstat`, `object_type` `symlink`), with the link text in `symlink_target`. Its `birth_time` is `null` when the walker has no birth time for the link.

`birth_time` often correlates with package installation, but `npm ci`, reinstall, copy, or move operations can reset it. `modified_time` changes on package rebuilds, updates and other directory changes, so it is a less stable installation indicator. A zero timestamp from the descriptor is the valid Unix epoch value, not an unavailable value.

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
derived from its path and reports `installed_by_lookup_error`.

`installed_by` is empty for top-level global packages. For a package directory
in a pnpm store, `installed_by` is the name of the project that owns the store. When the parent is a project
without a non-empty string `name` or without `package.json`, the value is the
project directory name, with no lookup error.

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

## Example output

This example shows the output structure. No live provenance record is available for this example. Its file objects have the key set of a live run on 2026-11-24.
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
      "metadata_source": "getattrlistbulk",
      "metadata": {
        "path": "/opt/homebrew/lib/node_modules/npm/node_modules/yallist",
        "source": "walker",
        "object_type": "directory",
        "mode": 16877,
        "access_mask": 493,
        "uid": 501,
        "gid": 20,
        "owner_user": "john.doe",
        "owner_group": "staff",
        "device": 16777234,
        "inode": 48151623,
        "link_count": 1,
        "logical_size": 192,
        "flags": 0,
        "stat_generation": null,
        "write_generation": 41,
        "modified_time": "2025-01-02T14:13:03.266721398Z",
        "modified_time_raw": "1735827183.266721398",
        "changed_time": "2025-01-02T14:13:03.266721398Z",
        "changed_time_raw": "1735827183.266721398",
        "accessed_time": "2025-01-02T14:13:03.266275358Z",
        "accessed_time_raw": "1735827183.266275358",
        "birth_time": "2025-01-02T14:13:03.266275358Z",
        "birth_time_raw": "1735827183.266275358"
      }
    },
    "path_installed": "/opt/homebrew/lib/node_modules/npm/node_modules/yallist",
    "manifest_path": "/opt/homebrew/lib/node_modules/npm/node_modules/yallist/package.json",
    "manifest_bytes": 812,
    "manifest_sha1": "0123456789abcdef0123456789abcdef01234567",
    "file": {
      "path": "/opt/homebrew/lib/node_modules/npm/node_modules/yallist",
      "source": "fstat",
      "object_type": "directory",
      "mode": 16877,
      "access_mask": 493,
      "uid": 501,
      "gid": 20,
      "owner_user": "john.doe",
      "owner_group": "staff",
      "device": 16777234,
      "inode": 48151623,
      "link_count": 3,
      "logical_size": 192,
      "flags": 0,
      "stat_generation": 0,
      "write_generation": null,
      "modified_time": "2025-01-02T14:13:03.266721398Z",
      "modified_time_raw": "1735827183.266721398",
      "changed_time": "2025-01-02T14:13:03.266721398Z",
      "changed_time_raw": "1735827183.266721398",
      "accessed_time": "2025-01-02T14:13:03.266275358Z",
      "accessed_time_raw": "1735827183.266275358",
      "birth_time": "2025-01-02T14:13:03.266275358Z",
      "birth_time_raw": "1735827183.266275358"
    },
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
[^pnpm-store]: [pnpm Docs: Motivation](https://pnpm.io/motivation) — the content-addressable global store and the hard links into each project.
[^pnpm-peers]: [pnpm Docs: How peers are resolved](https://pnpm.io/how-peers-are-resolved) — store entry names with peer-dependency suffixes.
[^npm-name-version]: [npm Docs: package.json, `name` and `version`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#name)
[^nvm-global]: [nvm README](https://github.com/nvm-sh/nvm) — NVM global package roots below version-specific Node directories.
[^apple-getattrlistbulk]: [Apple XNU: `getattrlistbulk(2)`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlistbulk.2)
