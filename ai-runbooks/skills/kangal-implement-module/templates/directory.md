# Directory Enumeration

Template for [`kangal-implement-module`](../SKILL.md) step 9.
Load it only for a module that reads this source format.

Broad discovery uses the shared filesystem consumer (step 3). A known
artifact directory is module-owned
([ACQ-7](../../../references/kangal-module-conventions.md#acq-7-shared-services)):
open it no-follow
([ACQ-2](../../../references/kangal-module-conventions.md#acq-2-reading-user-writable-paths)),
read entries from the descriptor, `Fstatat` each with `AT_SYMLINK_NOFOLLOW`,
and emit symlinks and non-regular entries as evidence. Reference:
`openPathUsing` in
[plugin_bundles.go](../../../../internal/modules/system/plugin_bundles.go).
Then collect each entry's metadata and parse its manifests.
