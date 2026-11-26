# File identity and SHA-1 enrichment

Part of the [collection orchestration contract](../kangal-collection-orchestration.md). Read it when `Plan()` declares the SHA-1 service.

`LazyServiceSHA1` is the single planned capability for path-based, verified
whole-file observation and hashing. A selected module obtains it through
`Run.SHA1(moduleName)`; an unknown module, an undeclared requirement, or an
unavailable handle is a deterministic error. There is no module-local path-open
or whole-file hashing fallback.

Do not route bytes a module already had to acquire for parsing, bounded raw
evidence, truncation accounting, or an artifact-specific pre/post integrity
comparison back through this path service. Compute SHA-1 over those owned bytes
locally without reopening the file. That is not a fallback for path-based
enrichment: the module already owns the read semantics, and another service read
would add I/O while losing the intended before/after distinction.
The one exception, the over-limit artifact of a known capped reader that stops
reading at its limit, is owned by BOUNDS artifact retention in
`kangal-module-conventions.md`.

The service contract has two explicit operations:

- `SHA1Handle.Observe(ctx, path)` requires an absolute canonical path (one
  `filepath.Clean` leaves unchanged; never resolved with
  `filepath.EvalSymlinks`), performs
  safe no-follow observation, and returns a caller-owned `FileReference`. The
  reference separates the exact non-symlink path the service may open from the
  discovered `OriginalPath`, symlink evidence, integrity issues, and the
  comparable Darwin `FileIdentity`. Modules do not synthesize the observed path
  or identity from unchecked metadata, pass a path whose lexical cleanup would
  change its meaning, or implicitly resolve a symlink target. When artifact
  semantics require explicit resolution, observe the resolved non-symlink
  target as a new safe path, then retain the original path/target as evidence
  without replacing the identity returned by `Observe`.
- `SHA1Handle.Digest(ctx, reference)` revalidates that caller's path against the
  expected identity before cache reuse or reading and again after reading. The
  result contains the lowercase whole-file SHA-1 and a cloned caller-specific
  reference. Analyst-facing `OriginalPath` or `SymlinkTarget` metadata does not
  itself request traversal; `Digest` verifies and reads only
  `FileReference.Path`. Post-read validation rewalks the full absolute path from
  the filesystem root, without retaining the directory chain, so an ancestor
  replacement cannot relabel the old digest with a newly resolved file.

Equivalent requests coalesce by path-independent file identity, excluding
access time because a read may update it. The first caller performs one
synchronous streaming read; equivalent callers wait on the in-flight result
with their own contexts, and every waiter re-enters its own path validation
before accepting the shared result. A cancelled leader or an error tied to one
hard-link path must not poison another caller; that caller retries through its
own path. Hold no service lock during file I/O and start no actor or worker that
depends on a module permit.

Cache only successful compact identity/digest values, keep the completed cache
bounded, and retain no source bytes. A symlink returns `FileSymlinkError`
without reading its target. A substitution or mutation returns
`FileIntegrityError`, with stable ordered issues, and never populates the
cache. Cancellation interrupts reads and in-flight waits; a cancelled leader
must not poison an active waiter. Closing the collection-scoped service releases
its completed cache state. SHA-1 is correlation/integrity evidence, not proof of
authenticity.
