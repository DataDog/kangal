# Darwin filesystem streaming

Part of the [collection orchestration contract](../kangal-collection-orchestration.md). Read it with [Live-source execution](live-sources.md#live-source-execution).

The shared filesystem provider is Darwin-only. It activates
`FilesystemInterestGitHooks`, `FilesystemInterestIDEArtifacts`,
`FilesystemInterestNPMManifests`, and `FilesystemInterestTimeline`. A selected
module obtains only its module-bound handle through
`Run.Filesystem(moduleName)`. An unknown module, an
undeclared filesystem interest, or an absent handle is a deterministic error. A module must not start
a private filesystem walk, attach a late consumer, build a private scan catalog,
or use a direct discovery fallback.

Resource construction pre-registers one fixed-capacity queue per selected
consumer. `Prepare` verifies handle readiness without discovering roots,
enumerating directories, or reading metadata. After atomic cohort admission and
the scheduler-owned `Stream` call boundary, one named provider worker starts.
Root discovery occurs in `Run`, never in `Plan` or `Prepare`.

Root discovery returns sorted `/Users/*` directories except `Shared` and
`Guest`, plus `/var/root` when running as root. This discovery without the directory service is a
named exception to ACQ-6 in `kangal-module-conventions.md`; merging directory
service accounts is a follow-up, and modules must not copy it. A non-root run uses the current
user's home. When Git hooks are selected, root discovery also adds `/` with a
Git-only interest mask. When npm is selected, it also discovers the effective
`npm root -g`, the common `/usr/local/lib/node_modules`,
`/opt/homebrew/lib/node_modules`, and `/usr/lib/node_modules` roots, and NVM
version-specific global roots under the selected homes. When Git is also
selected, these explicit npm roots carry both interests. Root discovery
canonicalizes, exact-deduplicates, and sorts roots. It retains a nested explicit
root, but treats it as a partition boundary in its parent walk. This walks the
nested subtree once and preserves that explicit root in
`FilesystemCandidate.Root()`. Register the configured boundary. When symlink
resolution succeeds, also register the resolved spelling so an alias reached by
a broader root does not repeat the explicit partition. A missing optional
common or NVM path is normal.
A command, lookup, read, or type failure during npm-only root discovery is an
npm source issue and does not make an IDE-only or Git-only route partial. Root
discovery uses non-following metadata for the final root entry and rejects a
symlink or non-directory as a root-discovery issue; it never resolves that root
target. All root discovery happens during source `Run`.

When the timeline interest is selected, add `/` with the timeline mask. A
timeline-only run does not need home or npm root discovery. When another
selected interest adds explicit home or npm partitions, preserve the timeline
mask on those roots. The broad walk then stops at each configured or resolved
partition spelling and the explicit root supplies that subtree once.

Before registering timeline partitions, request the stored path spelling of
each selected home/npm root with `getattrlist(ATTR_CMN_FULLPATH,
FSOPT_NOFOLLOW)`. Unlike `filepath.EvalSymlinks`, this normalizes case aliases
as well as ancestor symlinks, while preserving a final symlink for normal
no-follow rejection. Apply the verified firmlink translation and deduplicate
the resulting roots. Do not add this query to each entry or probe excluded
mounts to normalize their names. If root normalization fails, stream a timeline
coverage issue and remove only the timeline interest from that partition.

For a nested partition alias, first compare the bulk inode with the small set
of explicit-partition inodes. Only a possible match gets one `lstat`. Compare
that logical `lstat` device and inode with the logical identity recorded for
the explicit partition. Do not compare the physical `ATTR_CMN_DEVID` returned
with `FSOPT_RETURN_REALDEV` directly with logical `stat.st_dev`. If the alias
check fails, keep the subtree instead of risking a false partition match.

Before a timeline walk, read the mount snapshot and `/usr/share/firmlinks` once
as small scope-control inputs. Identify the disk family that supplies `/`.
Allow local APFS mounts from that family. Route another mount point as a
timeline boundary candidate, but do not route or descend through its mounted
subtree for the timeline interest. Mirror an exact mount boundary through a
validated firmlink so both namespace spellings use the same exclusion.

Validate a firmlink mapping only when the logical directory and Data-side
directory have the same available device and inode. Route the validated
Data-side directory as a boundary candidate and do not descend through it for
the timeline interest. Keep unique paths under `/System/Volumes/Data`
reachable. If a firmlink cannot be read, parsed, or validated, emit a coverage
issue and do not suppress its Data-side subtree. One exception applies: one
side does not exist (`ENOENT`), and the other side is a directory or also does
not exist (`/AppleInternal`). Then emit a `firmlink_not_present` issue. It
keeps evidence and is not a coverage issue. Any other error on either side
stays a coverage issue. If the mount snapshot fails,
make `/` a no-descent timeline boundary and emit a coverage issue. Do not allow
an uncontrolled external walk after scope discovery fails.

The provider coordinator schedules one traversal per admitted root through four
directory readers. Each reader uses its own 64 KiB `getattrlistbulk(2)` buffer.
Only the coordinator invokes discovery callbacks, applies interest-union
pruning, updates source counters, and routes candidates. A reader only opens a
directory after the coordinator admits it. Reader results use a capacity-eight
queue of at most 128 observations per batch. Module callbacks remain serial.

Repeat each directory `openat`, `fstat`, `fstatat` and `getattrlistbulk`
call that returns `EINTR` (Go sends `SIGURG` to preempt goroutines) through
`internal/sysretry`. The first call is inline. The helper repeats the call
only after `EINTR`, at most `sysretry.Limit` (100) times, with a context
check before each repeat. A call that still returns `EINTR` is an issue for that
directory. A cancellation during the repeats ends the walk with its cause and
no `EINTR` issue. Never repeat `close`: Darwin releases the descriptor before
`close` returns `EINTR`. A test hook replaces only the system call, never the
repeat. This limit is a provider limit, outside BOUNDS.

The SHA-1, code-signing, notarization and bundle providers use the same repeat.
The mount snapshot (`getfsstat`) uses it too. Module calls on an evidence path
must use it (ACQ-2). Outside the walker, a call that still returns `EINTR`
returns it to its caller.

The coordinator retains pending directory jobs and their ancestor identities,
not completed paths or file contents. The pending list is uncapped and can grow
on a wide tree; bounded result and consumer queues do not imply a fixed total
memory bound. There is no depth, directory-count, or execution-time cutoff. These are provider limits, outside BOUNDS.

A capacity-16 least-recently-used cache retains verified parent descriptors.
Borrowers pin an entry before releasing the cache lock and release the pin
after the child open. Eviction skips pinned entries and closes removed handles
outside the lock. Removed handles still occupy capacity slots until close
returns; only then can a replacement be retained. If all slots are pinned or
closing, skip the cache insertion without waiting; safe reopening still
collects the directory. Borrowing needs no
per-child descriptor duplication or close. Only parents with directory
children are retained. On a cache miss, reopen components relative to the pinned
root with no-follow flags. Do not add identity queries for intermediate component
opens. Avoiding repeated metadata calls on cache misses is a deliberate design
choice: a changed ancestor may go undetected if the final identity still matches.
Cached parent handles remain pinned and need no new identity query.
Before reading, compare the opened directory with
the bulk inode when available for ordinary directories. Native firmlinks and
mount points have different underlying-entry and target identities. Use the
returned `SF_FIRMLINK` or `ATTR_DIR_MOUNTSTATUS` mount-point marker to capture
the target with parent-relative `fstatat(AT_SYMLINK_NOFOLLOW)` at discovery,
only if the existing union of active consumer descent policies admits the path.
This worker-side predicate must be read-only; callbacks and counters stay serial.
Do not query the target of a boundary that every active consumer excludes.
Keep this target device/inode separate from bulk metadata and compare both
against the opened target before reading children. Report failed observations
and target changes as coverage errors. The extra target query is a filesystem
syscall and has no hard cancellation guarantee. Do not compare the bulk physical device with
the logical device from `fstat`. Keep missing bulk identity fields unavailable;
use the opened device/inode only for internal cache and cycle checks. Compare
that opened device/inode against its
ancestor chain and report a repeated ancestor as a coverage issue without
entering it. Do not use a global visited-inode set to suppress independent paths.
At most 25 walker-owned directory descriptors are open with these settings.
Normal file metadata requires no per-file `fstat`. Check each directory opened
for enumeration once, including one root check, not intermediate component opens.
Reuse that descriptor identity for cache and
ancestor checks when bulk identity is unavailable; do not overwrite the bulk
observation with it. Unknown entry types retain the separate `fstatat` fallback
described below.

A retained parent can outlive a rename. Its descriptor still names the original
object, while the recorded path is the discovery path. Consumers must retain
their content-open identity checks and partial-evidence handling. Cancellation
stops scheduling and unblocks queue operations; the coordinator joins every
reader and closes cached descriptors before returning. An in-flight filesystem
syscall blocked in the kernel can still delay cancellation. Debug diagnostics
report reader/cache capacity, cache activity, directory stat calls, pending-directory and descriptor
peaks, and partition duration.

The Git-hooks interest uses broad reachability. It matches `.git`
case-insensitively and routes the entry before pruning its subtree, so a `.git`
directory, pointer file, symlink, or other entry type becomes a seed candidate.
It never descends into a `.git` directory. Under the `/` partition it prunes
`/System`, `/dev`, `/Network`, `/net`, `/home`, `/cores`, `/.vol`,
`/.fseventsd`, `/.Spotlight-V100`, `/.DocumentRevisions-V100`,
`/private/var/db`, `/private/var/folders`, and `/private/var/vm`. Keep dependency
trees such as `node_modules`, `vendor`, Bazel output, and `.terraform`
reachable. Do not add a depth or directory-visit cap. Directory symlinks are not
followed, and repeated ancestor identities produce explicit coverage issues.
An arbitrary cap would truncate repository discovery.

The provider preserves the established IDE policy: prune hidden directories
except
`.vscode`, `.cursor`, `.windsurf`, `.claude`, and `.config`, and prune `Library`,
`Applications`, `System`, `Volumes`, `cores`, and `node_modules`. Match every
entry named
`hooks.json` or `tasks.json` in each other reachable directory, including
symlink and non-regular entry types. The five named hidden directories are prune
exceptions, not a finding allow-list.

The npm interest uses package layout, not a broad `package.json` filename
match. The first reachable `node_modules` directory outside any other
`node_modules` is a local project anchor. An explicit global root itself and a
nested `node_modules` directory are not anchors. Below a `node_modules`
directory, a direct package slot or a package slot below one `@scope` directory
is a package-directory candidate. A real `@scope` directory is traversal-only.
If a direct `@scope` entry is not a directory, the provider routes that scope
container once and does not enter or resolve it.
The same package-slot rule repeats below a package's own `node_modules`
directory. The provider routes the anchor, package slot, or blocked scope
container with its complete observation. It does not open or parse
`package.json`, and it does not use the manifest's declared dependency maps to
decide whether to descend. Thus, every structurally installed nested package on
a real traversed path is in scope, including a package that the parent manifest
does not declare. A package reachable only below a symlink target is not in
that traversal scope.

The npm home policy keeps the established exclusions for hidden directories
other than `.config`, and for `Library`, `Applications`, `Movies`, `Music`,
`Pictures`, `Public`, `Downloads`, and `__pycache__`. It also excludes the Go
package cache `go/pkg` in each home. The `GOPATH` environment variable does not
change these exclusions (pitfall C1). Inside `node_modules`,
prune hidden `.bin` and unrelated package content. Enter the pnpm store
`.pnpm` only at `.pnpm/<entry>/node_modules` and the hoisted
`.pnpm/node_modules`, and route their package slots; prune other store
content. Match `node_modules` and `.pnpm` in any letter case (the shared
`collection` predicates, which compare the length first): the default macOS
volume ignores letter case, and on a case-sensitive volume a variant only adds
records. An
explicit npm global root remains reachable even when its parent home path would
be pruned. Within
an installed package, descend only where the npm layout can lead to another
`node_modules` package set. A package-slot symlink is a matching candidate, but
the walker does not descend into it. Interest-union pruning must still descend
when any other selected route needs the subtree.

The timeline interest matches every entry that its startup-disk scope observes.
It descends through every permitted real directory. An unrelated mount or
validated duplicate firmlink directory remains a matching boundary candidate,
but the timeline interest does not descend below it. If another selected
interest needs that physical subtree, the shared walker can continue while the
timeline route still receives no descendants below its boundary. Count mount
and firmlink no-descent boundaries separately.

Request the full standard walker metadata for every source entry. Normalize the
returned device, inode, object type, independent permission access mask,
combined mode when possible, link count, UID, GID, logical size, flags, write
generation, and all four timestamps. Preserve each timestamp as raw seconds and
nanoseconds and as RFC3339Nano UTC text. `getattrlistbulk` does not
supply `stat.st_gen`; keep `stat_generation` unavailable for a bulk entry.
Darwin defines a zero `ATTR_CMN_GEN_COUNT` as invalid; keep `write_generation`
unavailable in that case. `ATTR_DIR_LINKCOUNT` is source-native. On APFS it
excludes the `.` and `..` entries, so it can differ from `stat.st_nlink`. Do not
compare these directory link counts as an integrity check.
Keep normalized field availability from the returned-attribute set. A field
that the filesystem did not return is unavailable, not zero. Entry order is
unspecified. Provider policy, modules, tests, and output must not depend on it.

Apply interest matching and pruning to each decoded entry. When object type is
unavailable or has no known vnode mapping, use a parent-descriptor-relative
`fstatat` with `AT_SYMLINK_NOFOLLOW` to classify that entry. On success, preserve
the valid bulk fields, replace the unusable object type with the recovered type,
and set the metadata source to `getattrlistbulk+fstatat`. When the bulk access
mask is available, combine it with the recovered type bits to make the mode.
Otherwise, keep the mode unavailable. Accept the fallback only when it returns
a known type and the bulk inode is available and matches `stat.st_ino`. Do not
compare the physical `ATTR_CMN_DEVID` returned by `FSOPT_RETURN_REALDEV` with
the logical APFS `stat.st_dev` value. Preserve the bulk device value in the
combined observation. Keep the original bulk diagnostic. A failed, missing, or
mismatched comparable identity changes no metadata and is a coverage issue.
Report a failed classification through one walker
callback. If the entry matches a consumer, attach the issue to that partial
candidate once. If the entry does not match but that consumer would enter it if
it were a directory, retain one issue because the unknown type can hide a
subtree. Do not count the same classification failure on both paths. Only a
matching symlink needs a best-effort `readlink`.
`FilesystemCandidate` is immutable
discovery evidence. `Metadata()` returns typed metadata with explicit field
availability.
`ObservationData()` returns an independent complete record map with root, path,
name, entry type, interests, symlink text, observation error, the walker
mechanism in `metadata_source`, and `metadata`: the FIELD file metadata object
(`collection.FileObject`, source `walker`). An unavailable metadata value is
`null`; a returned zero stays a valid zero. Do not emit separate available/unavailable
field lists. Every filesystem consumer must add this complete observation to
each candidate evidence record. Do not silently select a smaller walker field
set. The candidate contains no file bytes. `Interests()` returns a caller-owned
slice.

`FilesystemHandle.Consume` invokes the required candidate callback and optional
coverage-error callback serially in delivery order, then returns that
consumer's `FilesystemSummary`. The production queue capacity is 64 deliveries.
A full queue back-pressures the shared walk and the summary reports event count
and duration. The provider retains no full path catalog, artifact bytes, module
records, or disk spool.

Directory symlinks are not followed. The walker opens child directories with
`O_NOFOLLOW`. A matching symlink is still a candidate; retain its link text and
do not read its target in the provider. A parser can resolve a target only when
the link is part of the artifact semantics. The Git-hooks parser can explicitly
resolve a routed `.git` entry and the Git paths that it names. The npm parser can
explicitly resolve and open a package-slot symlink target. npm must use a bounded
safe validation and open flow, attempt only the target package manifest, and
retain the original candidate observation and link text. It must not enumerate
the target subtree. A routed package-slot link
sets `target_packages_unexpanded=true` and `evidence_partial=true`, even when
target validation or the manifest read fails. Count it in
`unexpanded_package_links_emitted`. The exception is a link whose resolved
target is a package directory in a pnpm store that the walker routes (the
store of the link's project or of an ancestor project in the same root): it
sets `target_pnpm_store_path`, is not partial, and counts in
`pnpm_store_package_links_emitted`. Each directory from the `node_modules`
directory that holds that store down to the parent of the target must open
for reading with no-follow, and the target must be a real directory.

A link in a pnpm store gets a compact, non-partial store link record
(`discovery_role="pnpm_store_link"`, counted in `pnpm_store_links_emitted`)
when all of these conditions are true:

- the walker observation has no error;
- a fresh `lstat` and `readlink` of the link agree with the walker
  observation;
- the fresh link text, followed one component at a time from the directory of
  the link, goes through real directories only;
- the text reaches a package slot of a store entry in the same store, and the
  walker routes that slot: each directory from the `node_modules` directory
  that holds the store down to the parent of the slot opens for reading with
  no-follow.

The kernel resolves `..` after it follows a symlink, so a lexical clean is not
sufficient. A slot or entry named `node_modules` in any letter case is a
nested `node_modules` directory, not a store package slot.

The record keeps the link text, the resolved target, `target_pnpm_store_path`,
the store entry that holds the link and the `lstat` file object of the link. It
reads no manifest. Any other link in a store gets a normal package-slot link
record with `pnpm_store_link_retained=true`.

Other consumers do not gain implicit permission to read a symlink target.
This exception does not apply to a non-directory direct `@scope` entry. The npm parser must not resolve or
enumerate that scope container. Count reachable symlinks that were not followed
in `symlinks_excluded`; they are not issues.
Surface
root-discovery, directory-open, bulk-read, entry-metadata and `readlink`
issues through the consumer summary. Keep exact issue and
pruning totals, but retain no more than 1,024 detailed issues per consumer and set
the truncation flag when needed.
A consumer that declares the timeline interest also receives every
issue that loses evidence as one ordered `FilesystemCoverageError`. An issue
that keeps evidence (`collection.IssueKeepsEvidence`) is not a coverage error. Attach the immutable candidate
when the affected entry was observed. Do not limit this durable failure stream
to the summary's 1,024 retained details. Preparation and fatal walk failures stay
in the terminal summary; the existing timeline module converts each non-empty
terminal field to one `coverage_error` before its status (a known deviation in
`kangal-module-conventions.md`; a new consumer follows OUT-7). A symlink that
is not followed does not make collection status partial
because target non-traversal is the provider contract.
The npm parser can still try a routed package-slot target manifest as described
above, but that record is partial because target packages remain unexpanded,
unless the target is in a routed pnpm store.
Other coverage issues are status evidence, not a fatal source failure. A
provider-wide prepare or walk failure returns one typed `FilesystemSourceError`
to the scheduler. `Consume` returns the terminal summary, counters intact and
`PrepareError` or `WalkError` set, with a nil error. Modules record that phase
per OUT-7 in `kangal-module-conventions.md` and do not return the
provider-owned error a second time.

Filesystem pruning is per interest. Descend into a directory when any selected
interest requires that subtree. A narrow IDE or npm interest must never prune
the broader Git or timeline route. Route each match and coverage delivery
immediately. The timeline consumer receives items during the same walk; other
modules do not wait for the full walk or for the timeline module to finish.
Back-pressure from the slowest attached route bounds delivery buffering.
Pending-directory memory still depends on the tree shape.

The walker only discovers entries and observes metadata. A module owns all
further artifact work. It must emit the complete walker observation. When it
opens content, it owns the no-follow open, the comparison before the read, the
content parse, and the descriptor check after the read. Compare only walker
fields that are available and in the module's stable comparison set. Exclude
access time because the read can update it, and exclude source-specific values
that do not have a descriptor equivalent. These integrity checks detect a
replacement or change between discovery, open, and read.

A partial walker observation does not automatically prohibit a module-owned
read. A module can continue when it has sufficient type and identity data for
its safe-open contract. It must retain the observation error and mark the
record as partial. If the available data is not sufficient, emit a
metadata-only record. A module that opens the artifact can use its descriptor
for standard record fields such as UID, GID, mode, and size. It must not change
the walker observation. The timeline consumer must not add one metadata call
per entry only to fill a field that the bulk result did not return.

`ide_automation` consumes its prepared handle inline. It safely opens a regular
candidate with `O_NOFOLLOW`, performs those checks, reads with a 64 KiB buffer,
and validates the open descriptor again after the read. It is a known capped
reader ([BOUNDS](../kangal-module-conventions.md#bounds-limits)): it retains at most 8 MiB
for raw output and JSON/JSONC parsing, but computes SHA-1 over the complete
stream. For an over-limit file, retain the prefix, exact original length,
whole-stream SHA-1, and truncation fields, and do not parse incomplete JSON.
This local SHA-1 is correct because the module already owns the bytes required
for primary artifact parsing.

`git_hooks` consumes routed `.git` seeds inline. It validates each entry as Git
metadata, resolves pointer files, linked worktrees, and `commondir`, reads the
system, owner-global, and repository config scopes, and enumerates default,
configured, and submodule hook directories. It must not keep or restart its old
broad filesystem walk. Attach the candidate's complete observation to the
repository or `repo_resolve_error` record made from that seed. Do not copy the
seed observation to derived hook records; those rows carry their own hook-file
metadata. Compute hook SHA-1 during the content read that the module already
owns instead of asking the lazy SHA-1 service to reopen the path. Emit one
terminal `collection_status` record with source, route, queue, candidate,
repository, hook, resolution, parser-error, and partial-coverage counters. A
hook read, hook-directory, submodule-walk, config, or `commondir` error must make
the status partial.

`npm_packages` consumes package-directory, local `node_modules` anchor, and
blocked scope-container candidates inline. For a package slot, it reads the
bounded `package.json` relative to the safely opened package directory. For a
local anchor, it reads the sibling project manifest through the safely opened
parent. A package-slot symlink uses the explicit safe target flow above. It
attempts the target manifest only. It remains partial with
`target_packages_unexpanded=true`, and it contributes to
`unexpanded_package_links_emitted` whether or not target or manifest access
succeeds, unless its target is in a routed pnpm store (see above). Nested packages that are available only through that target are not
collected. A blocked scope container produces one durable partial record
without an open, target resolution, or child enumeration. That record has the complete walker
observation, `discovery_role="scope_container"`, `target_followed=false`,
`scope_packages_unexpanded=true`, and link text when available. Its child
package names are unavailable. Any later expansion must be an explicit central
provider policy; the module must not start a private walk.

A local `node_modules` anchor that is a symlink is not followed, by user
decision. The module checks the link with a fresh `lstat` and `readlink`
relative to the opened project directory, and reads the sibling project
manifest. It resolves the link text one time and does an `lstat` of the result,
without an open or a listing of the target. The record has
`anchor_link_not_followed=true`, `resolved_node_modules_path`, `target_exists`
and `target_file`. It is not partial, also when the link is dangling, and
`anchor_link_targets_excluded` counts it. A file or another non-directory
entry in a package slot, other than a blocked scope container, is not a
package. The module writes it as an `excluded_entry` with the complete walker
observation and counts it in `non_directory_slot_entries_excluded`.

The module, not the provider, owns manifest opening, device/inode checks,
bounded content retention, JSON parsing, and lowercase whole-stream SHA-1. It
reads with a 64 KiB buffer and retains at most 8 MiB (a known capped reader,
[BOUNDS](../kangal-module-conventions.md#bounds-limits)). On success,
`data.manifest` contains
the complete decoded JSON object. Mirror non-conflicting source keys at the
`data` top level for compatibility, but collector-owned top-level keys always
win. Thus, a source key collision remains in `data.manifest` and cannot replace
filesystem or integrity evidence. A present but unreadable, truncated,
non-regular, or unsafe manifest produces partial evidence instead of being
silently dropped. A malformed manifest keeps its raw bytes, a manifest without
a non-empty string `name` or `version` sets `missing_identity_fields`, and an absent
`package.json` (`ENOENT` on open) sets `manifest_absent`; none of these is
partial, because no evidence is lost.

npm package classification is derived from the candidate root and structural
path. It must not depend on candidate arrival order. `installed_by` uses bounded
parser context or an on-demand safe parent-manifest lookup. The existing npm
module keeps at most 1,024 parent-name entries (a known deviation outside
BOUNDS), and retain at most 4 KiB for each decoded name in this
attribution cache. Cache both successful results and diagnostics; a cache hit
must not reread the parent until replacement or eviction. Any attribution
diagnostic is a failed enrichment; it does not make the child partial
(OUT-7). When no acceptable decoded name
is available, use the path-derived fallback and emit
`installed_by_lookup_error`. A project parent (not a package slot) can have no
non-empty string `name` or no `package.json`. That is not a failed lookup. Use
the project directory name with no `installed_by_lookup_error`. An oversized name must stay complete in the parent
record's `data.manifest`. The module must not retain a full package graph or wait
for the walk to finish. It performs no private recursive walk and keeps no
complete candidate catalog. It emits one terminal
status record with source-global, routed, parsed, partial, pruned, symlink,
integrity, queue-pressure, blocked-scope, and bounded source-issue information.
The coverage-boundary counts are `scope_containers_emitted` and
`unexpanded_package_links_emitted`.

`filesystem_timeline` consumes entry observations and coverage failures inline.
Emit one `filesystem_entry` with the complete `filesystem_observation` for each
candidate. Use its available modification time as `event_time`; otherwise use
collection time and count the fallback. Emit one `coverage_error` for each
non-symlink `FilesystemCoverageError`; attach the complete observation when the
delivery has a candidate. Its event time is diagnostic collection time. An
issue that keeps evidence (`collection.IssueKeepsEvidence`) is never a
`FilesystemCoverageError`; it stays in `source_issues`. A directory that macOS
protects (`data_vault`, `protected_by_macos`) also comes as one ready-made
`collection.Exclusion` through the `Exclusion` callback, which the timeline
gives to `st.Exclude`. Every current consumer (Git hooks, IDE automation,
npm and the timeline) sets the callback. So each protected path has its
`excluded_entry` in every walker module whose route needs that subtree. A consumer without that callback
gets the count in `FilesystemSummary.Excluded`, so each path still counts one
time under `data_vaults_excluded` or `protected_by_macos_excluded`. A
symlink candidate remains an entry record and expected no-follow behavior does
not produce a coverage record or make status partial by itself.

The timeline module opens no path and requests no lazy service. It performs no
content read, SHA-1, signing, notarization, bundle parse, UID/GID name lookup,
ACL or xattr lookup, allocation lookup, or per-entry metadata repair. It keeps
no complete candidate catalog or spool. Count entry records, coverage records,
observation errors, symlinks, `getattrlistbulk+fstatat` observations, missing
object types, and event-time fallbacks. The terminal status also keeps the
mount and firmlink no-descent counters, `data_vaults_excluded` and
`protected_by_macos_excluded` (with one `excluded_entry` for each path), exact source issue total, bounded issue
sample and queue pressure, through `st.AddFilesystemSummary` (OUT-4). Emit exactly
one terminal status when the callback remains usable. The module belongs to the automatic `filesystem` and `all` groups;
documentation and live-test guidance must warn that it can emit millions of
records and multiple gigabytes.

Consumer release is idempotent. A callback failure, context cancellation, or
early module return detaches that queue before the module permit is released.
The last release cancels the source. `Close` leaves no source worker, queue,
goroutine, or permit behind.
