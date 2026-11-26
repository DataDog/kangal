# Required validation

Part of the [collection orchestration contract](../kangal-collection-orchestration.md). Read it when a change touches a provider, the planner, the scheduler or CLI concurrency.

When changing this contract, test at least:

- exact, pure plans and deterministic plan merging;
- a module that declares both filesystem and Unified Log is rejected before
  provider construction, output acquisition, or host work;
- separate modules can select filesystem and Unified Log in one collection,
  each live source forms its own cohort, and lazy requirements create no cohort;
- undeclared or missing resource access fails without direct-acquisition fallback;
- a cohort one larger than a positive limit fails before any `Stream` call or
  source worker starts;
- resource construction registers every bounded queue, and `Prepare` verifies
  those subscriptions without reading the source;
- a `Prepare` failure sends terminal failure summaries through its
  pre-registered handles, admits dependent modules for status/partial output,
  and never starts the failed worker;
- an exact-fit cohort is admitted together, every goroutine reaches the
  scheduler-owned Stream-call boundary, and only then does the worker start;
- pending consumers have no goroutine and consume no permit;
- later independent modules are not blocked by an unready cohort;
- each admitted consumer consumes one normal permit and retains independent
  status/error handling;
- exactly one coordinator per selected live source serves all of its consumers;
  the filesystem coordinator owns four directory readers outside the module
  permit count, and joins them before the source returns;
- consumer failure detaches it without blocking the remaining consumers;
- source failure and cancellation unblock consumers and leave no worker, queue,
  goroutine, or permit behind;
- bounded-channel back-pressure and simultaneous completion pass race tests;
- a combined Unified Log source with no `all` consumer delivers each malformed
  line, unchanged, to every consumer that is reading. Each consumer receives the
  raw bytes and parse error (and an oversized line's original length and SHA-1)
  ([Unified Log streaming](unified-log.md));
- a combined source skips a consumer that stopped reading, and the other
  consumers still receive the line;
- a combined source returns the cancellation cause when the collection is
  cancelled during a delivery, and a consumer whose queue did not receive the
  copy does not count it;
- a combined source sends no `UnifiedLogItemGap` and counts no line in
  `UnroutableMalformed`;
- a broad source sends each sudo-interest consumer one
  `UnifiedLogItemGap` for each malformed line it did not receive, through the
  same queue and before later entries, and no routed counter includes it.
- the gap control waits for queue space instead of being dropped, and `all` and
  device-only consumers receive none.
- `Run.Filesystem` permits declared access and rejects unknown, undeclared, or
  missing access without starting a module-owned walk;
- filesystem construction pre-registers one capacity-64 queue per selected
  module, while `Prepare` performs no root discovery, walk, metadata read, or
  `readlink`;
- the filesystem worker starts only after atomic cohort admission and the
  scheduler-owned `Stream` call boundary, then discovers roots in `Run` and
  performs one queued `getattrlistbulk` walk per root with a per-reader 64 KiB
  buffer;
- each opened directory uses one descriptor `fstat` for identity checks, while
  normal files use bulk metadata and only an unusable child object type triggers the
  parent-relative no-follow `fstatat` fallback;
- the walker decodes multi-entry batches, honors the returned-attribute set,
  marks missing metadata as unavailable, and does not require stable entry
  order;
- a zero write generation stays unavailable, and no test assumes that an APFS
  directory `ATTR_DIR_LINKCOUNT` equals `stat.st_nlink`;
- every routed candidate exposes the complete walker observation, and each
  consumer keeps all of it on the evidence record made from that candidate
  while it owns further parsing and integrity checks;
- root partitioning gives `/` the selected broad Git and timeline interests,
  gives selected home roots all selected interests, and gives explicit npm
  roots npm plus the selected broad interests, so nested roots are walked once
  without widening IDE or npm policies; exact aliases need no extra metadata
  read, while a bulk-inode hit uses one rare logical `lstat` identity check;
- timeline scope admits local APFS mounts from the startup disk family, records
  but does not enter unrelated mount boundaries, suppresses only validated
  duplicate Data-side firmlink subtrees, keeps unique Data paths reachable,
  mirrors mount boundaries through validated firmlinks, and fails closed at
  `/` when the mount snapshot is unavailable;
- Git matching routes every case-insensitive `.git` entry before subtree
  pruning, never enters `.git`, keeps dependency trees reachable, applies the
  fixed broad-root exclusions, follows no directory symlink, and uses no
  arbitrary depth or visit cap;
- Git parsing consumes seeds inline with no private broad-walk fallback,
  preserves the complete seed observation on repository and
  `repo_resolve_error` records, keeps derived hook rows separate, computes SHA-1
  during its owned hook read, and emits one terminal status record;
- IDE matching and pruning use the decoded path, name, and entry type, and only
  matched `hooks.json`/`tasks.json` candidates enter the bounded route;
- npm matching uses local `node_modules` anchors and structural package slots,
  includes scoped and undeclared nested installed packages on real traversed
  paths, routes a
  non-directory direct scope container once without target or child expansion,
  and does not parse manifests in the provider;
- npm parsing is bounded and order-independent, emits the full walker
  observation and lowercase SHA-1, uses explicit safe package-link target
  manifest handling, marks the unexpanded target subtree as partial unless
  the target is in a routed pnpm store, emits a compact non-partial record
  for each pnpm store link whose fresh link text resolves through real
  directories to a routed store package, keeps a normal link record for a
  link through a hidden symlink and `..`, reads the store location with the
  layout predicates of the walker, which match `node_modules` and `.pnpm` in
  any letter case (a shared table that both sides run), leaves
  blocked scope containers unresolved, describes a symlinked `node_modules`
  anchor without following it (not partial, `anchor_link_targets_excluded`),
  writes a non-directory package-slot entry as an `excluded_entry`
  (`non_directory_slot_entries_excluded`), retains no private walk or full package
  graph, preserves colliding source keys without letting them replace collector
  evidence, and emits partial evidence plus one terminal status record with
  `scope_containers_emitted` and `unexpanded_package_links_emitted`;
- npm parent attribution retains at most 1,024 cache entries and 4 KiB per
  decoded name; an oversized source name remains complete in `data.manifest`,
  while child records use the path fallback and report the lookup diagnostic,
  which is not partial (a failed enrichment); a project parent without a
  non-empty string `name` or without `package.json` gives the path fallback
  with no diagnostic;
  cache hits reuse success or diagnostic results without a new parent read, and
  `installed_by_lookup_failed_count` counts affected children rather than
  parents or reads;
- npm event timestamps use explicit metadata availability; an available zero
  birth time remains the Unix epoch and does not trigger a fallback;
- directory symlinks are not followed, matching symlinks and other non-regular
  entries retain evidence without target reads, and root/directory/bulk/entry/
  readlink coverage issues produce exact totals plus up to 1,024 retained issue
  details;
- a symlink that is not followed counts in `symlinks_excluded`, is not an
  issue and does not make collection status partial; the npm parser can still try a routed package-slot target manifest
  explicitly, but the record remains partial because target packages are
  unexpanded, unless the target is in a routed pnpm store;
- the timeline route receives every coverage failure even after the
  1,024-detail summary sample is full, preserves a related candidate when one is
  available, and applies the same bounded queue pressure as candidate delivery;
- `filesystem_timeline` emits each complete observation and coverage failure
  inline, performs no open or enrichment, uses available modification time or
  a counted collection-time fallback, retains no catalog or spool, and emits
  one exact terminal status with scope, fallback, error, pressure, and partial
  counters while the callback remains usable;
- queue pressure, consumer detachment, last-release cancellation, source
  failure, and simultaneous completion leave no worker or blocked sender;
- per-interest pruning descends whenever any selected interest needs a subtree,
  so Git, npm, and the timeline route cannot be hidden by a narrower
  policy; and
- the IDE parser (a known capped reader, BOUNDS) uses no-follow open and
  identity checks, retains at most 8 MiB,
  hashes the complete stream with SHA-1, skips incomplete JSON parsing, and
  emits status or partial evidence for every usable failure path;
- `Run.SHA1` permits declared access and rejects unknown, undeclared, or missing
  service access without fallback;
- `Observe` rejects non-absolute or non-canonical input, returns independent
  `FileReference` evidence, refuses final and intermediate symlinks, and never
  reads their targets;
- `Digest` coalesces equivalent identities into one streaming read, revalidates
  every caller path and cache hit, accepts retained analyst-facing path/symlink
  evidence without treating it as a traversal request, bounds successful
  compact cache state, and rejects pre-read/post-read content mutation or an
  ancestor-directory replacement without caching it;
- a path-specific hard-link leader failure is not returned as another caller's
  path evidence; the waiter revalidates or retries through its own path;
- SHA-1 reads and in-flight waits propagate cancellation without stranding or
  poisoning other callers;
- typed code-signing, notarization, and bundle accessors reject unknown,
  undeclared, and unavailable access without a local fallback;
- identical file enrichment calls coalesce before one leader acquires the
  shared four-slot command gate, while different calls never exceed that gate;
- command parsing uses absolute fixed tools, bounded output, strict source
  lines, exact assessment kinds, and stable negative-result evidence;
- cancellation while waiting, running, or following a cancelled leader leaves
  no slot, goroutine, or poisoned completed entry;
- the bundle service validates absolute canonical paths and executable
  basenames, reads each cacheable plist version once, and uses only
  `CFBundleExecutable`;
- the bundle service returns a decoder panic as a stable error, caches no bytes
  or full map, and safely observes the executable;
- the bundle service rejects a bundle-directory swap between the plist read and
  executable resolution with an integrity error; and
- bundle-level command calls stay bounded but do not share in-flight or
  completed results.

Keep [public architecture prose](../../../docs/ARCHITECTURE.md), its
[planning](../../../docs/assets/collection-planning.svg),
[module-scheduling](../../../docs/assets/collection-runtime.svg),
[shared-resource](../../../docs/assets/collection-resources.svg),
[shared-filesystem data](../../../docs/assets/collection-filesystem-data.svg),
[shared-filesystem execution](../../../docs/assets/collection-filesystem-execution.svg),
[filesystem-timeline scope](../../../docs/assets/filesystem-timeline-scope.svg),
[filesystem-timeline stream](../../../docs/assets/filesystem-timeline-stream.svg),
[shared Unified Log](../../../docs/assets/collection-unified-log.svg),
[file-identity/SHA-1](../../../docs/assets/collection-file-identity.svg),
[lazy-enrichment data](../../../docs/assets/collection-lazy-data.svg),
[lazy-enrichment concurrency](../../../docs/assets/collection-lazy-concurrency.svg), and
[output](../../../docs/assets/collection-output.svg) diagrams, CLI concurrency help,
module implementation/testing skills, and `/kangal-review` consistency checks
aligned with this reference whenever the contract changes.
