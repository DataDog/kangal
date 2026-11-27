# Code-signing, notarization, and bundle enrichment

Part of the [collection orchestration contract](../kangal-collection-orchestration.md). Read it when `Plan()` declares a code-signing, notarization or bundle handle, with
[file identity and SHA-1](file-identity.md#file-identity-and-sha-1-enrichment)
for `FileReference` and canonical paths.

`LazyServiceCodeSign`, `LazyServiceNotarization`, and `LazyServiceBundle` are
independent planned capabilities. A selected module obtains them through
`Run.CodeSign(moduleName)`, `Run.Notarization(moduleName)`, and
`Run.Bundle(moduleName)`. Unknown modules, undeclared capabilities, and absent
handles fail deterministically. A module must not use a direct command, plist
resolver, or local cache as a fallback.

File code-signing and notarization requests accept only a `FileReference`
returned by safe observation. The service validates the reference before an
external command and again after it. A completed result key contains the Darwin
file version and enough request context to prevent path-sensitive diagnostics
or Gatekeeper policy from crossing targets. Notarization keys also contain the
execute or kext assessment kind. Equivalent in-flight requests coalesce before
the leader requests subprocess capacity. Returned signing-authority slices and
file references are cloned for each caller.

The code-signing service runs `/usr/bin/codesign --display --verbose=4`.
`Signed` retains Kangal's established meaning: a real certificate-authority
chain was found. Command success alone does not make an ad hoc signature
`Signed`. Normalize sentinel values such as `Authority=(unavailable)` and
`TeamIdentifier=not set` to absent values.

The notarization service runs `/usr/sbin/spctl --assess` with the declared type,
`--verbose=4`, `--ignore-cache`, and `--no-cache` (a kext uses other arguments,
below). Treat a target as notarized
only when the command succeeds and a complete `source=` line has the exact
accepted value `Notarized Developer ID` or `Mac App Store`. Do not find a
source token inside an unrelated diagnostic or target path. Preserve negative
verdicts and bounded tool diagnostics in the compact result.

`spctl` has no kext type. A kext assessment runs `spctl --assess --type install
-vv --ignore-cache --no-cache` and keeps the bounded output in `Output`. The
service maps the result:

- exit 0 with an accepted `source=` value: `notarized`;
- exit 3 with `source=Developer ID`: `not_notarized`;
- exit 3 with `source=no usable signature`: `unsigned`;
- exit 3 with only `origin=macOS Software Signing`: `apple_platform`.
  `spctl` does not verify the origin name, so the caller must confirm the
  Apple anchor with `VerifyAppleBundle`;
- exit 0 without an accepted `source=` value: `indeterminate`;
- a bare rejection (an ad hoc signature), other output, truncated output or a
  timeout: `assessment_error`.

`CodeSignResult.Unsigned` is true only when `codesign` gives the one-line
diagnostic `<path>: code object is not signed at all`. A failed integrity
check clears it.

Both command services share one collection-scoped, context-aware semaphore of
four slots. For file requests, only an elected unique-request leader acquires a
slot; duplicate waiters use their own contexts and hold no service slot. Each
bundle command call acquires a slot after validation. The caller runs the
command synchronously on its admitted module goroutine and releases the slot
before return. No service starts an actor or worker, requests a module permit,
or holds a command slot while it calls another lazy service. Thus a caller can
wait while it retains its current module permit, but that wait cannot form a
cycle with the module limit.

Use absolute command paths, a fixed minimal `PATH`, `LC_ALL=C`, and `LANG=C`.
Reject newline characters in command targets. Bound combined command output
before it enters memory or a result. Cancellation and integrity failures are
not completed-cache entries. A cancelled leader lets an active waiter retry.
Completed compact results, including stable negative assessments, may remain in
the bounded cache for the current execution. When collection execution ends,
the orchestrator closes the services and clears their caches.

`BundleHandle.Metadata` accepts an absolute canonical Darwin bundle path. It
safely reads `Contents/Info.plist` and uses only `CFBundleExecutable`. The types
of other plist values do not change the result. A plist that the decoder cannot
parse, or that is larger than 4 MiB, causes an error.
The service validates `CFBundleExecutable` as one basename before joining it
beneath `Contents/MacOS`, then safely observes that executable and returns its
`FileReference`. The preflight bundle-directory identity is revalidated after
the executable resolves, so a persistent bundle swap between the `Info.plist`
read and the executable observation surfaces as an integrity error instead of
a mixed-generation result.

The cache keeps only the validated executable name or a stable error for that
`Info.plist` version. A stable error is a size-limit, decode, or
`CFBundleExecutable` validation error. The cache holds at most 2048 entries, and
each cached name or error text is at most 8 KiB. It does not keep source bytes,
a decoded plist, or the executable reference. For each call that has a valid
executable name, the service observes the executable again.
When the full plist is primary forensic evidence, the module keeps that
artifact-specific read and does not add a duplicate bundle-service read.

`CodeSignHandle.VerifyAppleBundle` runs `codesign --verify -R=anchor apple`
once. `codesign` checks the signature before the requirement. Exit 0 means
`apple`. Only exit 3 with the exact requirement-mismatch diagnostic means
`non_apple`: `test-requirement: code failed to satisfy specified code
requirement(s)` on macOS 26, `<path>: does not satisfy specified
requirement(s)` on earlier versions. Unsigned and known invalid
signatures remain separate outcomes. Truncated, unexpected, cancelled, access,
and integrity failures are `unknown`, never non-Apple findings. These bundle
calls use the existing bounded command gate and pre/post path integrity checks;
they do not cache or coalesce by a directory identity.

Bundle-level `codesign` or kext assessment can use an absolute canonical bundle
path when artifact semantics require a directory target. These calls use the
same four-slot command gate but do not share in-flight or completed results: a
directory identity does not describe `CodeResources`, nested resources, or a
stapled ticket. The macOS tools reopen the target pathname. Pre/post/full-path
checks detect persistent replacement but cannot eliminate a transient
replace-and-restore race during the command. Do not copy the target to a
temporary path because that changes bundle, extended-attribute, and Gatekeeper
semantics.
