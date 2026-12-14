# What Kangal covers

This page gives the scope and the evidence limits of the shared sources and
services that modules use. The [Architecture](../ARCHITECTURE.md) page gives
the implementation and the diagrams.

## Filesystem walker

One Darwin metadata walk supplies candidates to four modules. The walker
selects the start directories, reads metadata and sends entries to the
modules. Each module parses artifacts and makes evidence records. For the
data flow diagram, see
[Shared Darwin filesystem walker](../ARCHITECTURE.md#shared-darwin-filesystem-walker).

| Module | Shared input and module responsibility |
|---|---|
| [Git hooks](../execution/git_hooks.md) | Receives `.git` seeds. The module resolves Git paths and reads hooks. |
| [IDE automation](../apps/ide/ide_automation.md) | Receives `hooks.json` and `tasks.json` candidates. The module reads and parses the artifacts. |
| [npm packages](../packages/npm.md) | Receives package slots and local project anchors. The module reads manifests. |
| [Filesystem timeline](../filesystem/filesystem_timeline.md) | Receives entry metadata and coverage failures. It does not read content or enrich entries. |

**Shared scope**

Each module that uses the walk has its own rules for the directories that it
needs. The shared walk enters a directory if any selected module needs it.
The narrow rules of one module do not remove entries from the input of a
module with broader rules.

The timeline uses startup-disk scope. Mounts outside that scope and validated
duplicate firmlinks are boundary entries. The timeline does not receive their
descendants, even when another selected module needs those directories.

A firmlink entry can be missing on this Mac. One side does not exist, and
the other side is a directory or also does not exist. An example is
`/AppleInternal`. Then the timeline gets an issue of kind
`firmlink_not_present`. The walker still walks a side that exists, so no
evidence is lost.

The walker does not read file content or follow directory symlinks. Matching
links keep their metadata and available link text. Target reads must agree
with artifact semantics and use safe handling. A link observation alone does
not let a module follow the target. The module pages explain target handling.

**Metadata and coverage**

Each candidate keeps the full metadata observation. An unavailable value is
`null`. A returned zero stays zero. On APFS, the device ID that the walker
records can be different from the device ID that `stat` gives. Each
observation keeps its own device meaning. Module content readers use their
own integrity checks. These checks do not replace the walker observation.

Each consumer summary lists every issue. The timeline also receives every
coverage failure that is not about a symlink. The timeline module emits
coverage records for those failures and for terminal source failures. A path
that macOS protects gets an `excluded_entry` record instead of a coverage
record. A `firmlink_not_present` issue gets no record. A symlink that the
walker does not follow does not make the status partial by itself.
Do not use missing coverage as proof that an artifact does not exist.

**Paths that macOS protects**

macOS does not let root with Full Disk Access read data vaults and some other
paths. The walker does not enter such a directory. The timeline keeps its
entry record. Each module that uses the walker, and whose route needs that
subtree, writes one `excluded_entry` record for the path. The status record
of that module counts the path one time, in
`data_vaults_excluded` or `protected_by_macos_excluded`. These paths do not
set `partial`. The rules are in
[Paths that macOS protects](status-record.md#paths-that-macos-protects).

Some of these paths contain forensic evidence that a live collection cannot
read, for example:

- the LaunchServices data vault (file names that end in `LaunchServices.dv`);
- the QuickLook thumbnail cache (`thumbnailcache`);
- the `routined` data vault (`routined/dv`);
- the configuration profile store (`ConfigurationProfiles/Store`);
- `/private/var/db/lockdown`, which has no `UF_DATAVAULT` flag.

To examine these paths, make a full-volume acquisition (a disk image).
Then examine the image offline. A logical copy on the live Mac does not
contain these paths.

**Live collection limits**

Collection is live. It is not an atomic snapshot. Metadata and content can have
different observation times. Path checks cannot detect every replacement between observations.
An `all` collection includes the timeline and can produce millions of records
and tens of GB.

The status keys of the walker are in
[Filesystem walker status keys](status-record.md#filesystem-walker-status-keys).

## Unified Log provider

The selected Unified Log modules share one log process. A broad query can
supply both `unifiedlogs` and `connected_devices`. The focused module applies
its own device filter. `sudo_history` uses the focused
`sudo_commands` query. When you select two or more modules with different
focused queries, Kangal runs one query that matches the events of all of them.
Each focused module receives only its own matches.

Malformed lines keep all their raw bytes and diagnostics.
A combined query delivers each malformed line to every focused consumer that is
reading.
Source counts and the counts that each module receives have different meanings. A broad or combined
trailer count is not a focused device count.
The query has no provider-specific timeout. The collection context can cancel it.

The status keys of the provider are in
[Unified Log status keys](status-record.md#unified-log-status-keys).

## Home discovery

Launch Items, BTM Login Items, TAL Apps Relaunch, Login Hooks, DYLD Environment,
Shell Startup Files and Connected Devices share home discovery. Module pages
define which homes they read and which discovery results they emit.

Discovery combines directory-service (`dscl`) homes with the current user's
home, `/var/root` and directories under `/Users`, except `Shared`.
It keeps partial `/Users` listings. It reads each home once and treats `/private`
aliases as one path. For a shared home, it selects the account with the lowest UID.

The account name is the first `RecordName` value. Filesystem-only homes have no
account name, except the current user's home. That home keeps its account-database
name and UID when `dscl` fails or `/Users` is unreadable. A named current-user entry
also supplies the name when the `/Users` listing finds the same home without one.

Discovery checks local home paths with `lstat` and does not follow a home symlink.
Local paths are under `/Users`, `/var/root` or `/private/var/root`, including their
`/System/Volumes/Data` forms. This comparison is case-sensitive.
Directory-service and current-user homes outside these paths pass through without
this check. Connected Devices applies a separate local-path allowlist.

A `dscl` command or decode failure and a `/Users` listing failure are whole-source
errors. For each one, the module writes a `collection_error` record and a
`source_errors` entry in its status record ([status record](status-record.md)).
Collection continues with the available homes. An empty decoded `dscl`
result is not a source failure.

The modules with discovery status use these common issue kinds:

| `kind` | Meaning |
|---|---|
| `shared_home` | Several accounts give this home. Each other account has an issue whose `account` gives its directory-service name. The `path` is the home as discovery gives it. The `error` text names the account. |
| `home_without_account` | Only the file system gives this home. When `dscl` fails, discovery reports no issue of this kind. |
| `home_symlink` | The home path is a symlink. Discovery does not follow it. |
| `home_not_directory` | The home path is not a directory. |
| `home_unreadable` | Discovery cannot `lstat` the home path. In the shared home discovery of the system modules, a home that macOS protects gets an `excluded_entry` record instead of this issue. See [Paths that macOS protects](status-record.md#paths-that-macos-protects). |
| `unusable_uid` | A directory-service account has a home but no valid UID. |
| `unlisted_home_symlink` | A `/Users` entry is a symlink. Discovery does not follow it. |
| `current_user_unavailable` | The account database cannot identify the current user. The issue has an empty `path`. |

`shared_home` and `home_without_account` do not set `partial`. The other kinds do.
Module field references describe issue fields, list limits and status availability.

Source: [`launchd.go`](https://github.com/DataDog/kangal/blob/main/internal/modules/system/launchd.go).

## File identity and SHA-1 enrichment

Refused links and identity changes produce errors. Target resolution does not
let later reads follow links.

SHA-1 gives correlation and integrity observations. It does not prove
authenticity.

## Code-signing, notarization, and bundle enrichment

Modules keep the full plist when they use it as evidence.

External tools reopen paths. A path can change and then change back between
identity checks. A signature or policy result does not prove benign intent.
Nested code or a stapled ticket can change without a change to the directory
identity.

## Error isolation

A module failure does not stop other modules. When a shared source fails,
Kangal tells each module that uses it. The status record of each of these
modules gives the failure in `source_errors`.
Output failures can prevent status delivery.
