# VS Code extensions

**Category**: Apps<br>
**Evidence type**: Filesystem + JSON (`package.json`, `extensions.json`)<br>
**Default paths**: `~/.vscode/extensions` (and user-specific equivalents)<br>
**Source code**: `internal/modules/apps/ide/vscode.go`<br>
**Last updated**: 2026-11-25

## Description

### Evidence context

VS Code extension manifests contain extension identity and function information.[^manifest] They do not prove that an extension ran.

### What Kangal collects

Kangal reads manifests, matching index entries and directory metadata from fixed VS Code extension roots. Each record contains fields for one extension directory.

## Record kinds

### Extension record

The module emits one extension record for each extension directory. The record has no `record_kind`.
When Kangal cannot read or parse the manifest, the record has `manifest_error` and the directory fields only. See [`data.manifest_error`](#datamanifest_error).
An unreadable extensions root gives a `collection_error` record.
If Kangal cannot read or decode the index, a `collection_error` record shows it, and extension records have no index enrichment.
An empty result with `partial: false` does not prove that no extensions exist.
The module follows a symbolic link to an extension directory. It does not follow a `package.json` or an `extensions.json` that is a symbolic link.

### `collection_error`

One record for each failed source. The run continues with the next source. Sources are home discovery, each `~/.vscode/extensions` root and each `extensions.json`. An absent root or an absent `extensions.json` is not a failure. A failed `package.json` is not a failed source: the extension record shows it. Fields:

- `record_kind`: `collection_error`.
- `source`: the source path, or `home_discovery`. The status record uses the same key in `source_errors`.
- `path`: the source path. It is not present for `home_discovery`.
- `error`: the step that failed and the error text, as `<step>: <error>`. The step is one of `discover`, `stat`, `read`, `parse`, `read_dir`.
- `content_base64`: the bytes of `extensions.json` that Kangal read, as standard base64. It is present after a `parse` failure or for a file above the read limit.
- `content_sha1`: the SHA-1 hex digest of the bytes in `content_base64`.
- `content_original_length`: the number of bytes in `content_base64`.
- `content_file_size`: the file size in bytes, or the number of bytes that Kangal saw when the file grew during the read. It is present only when `extensions.json` is larger than the read limit of 8 MiB. It is a read-limit diagnostic beside the [file metadata object](../../output/record-schema.md#file-metadata-object), not a key of it, and can differ from the `logical_size` of that object.
- `content_truncated`: `true` when `extensions.json` is larger than the read limit. `content_base64` then holds the first 8 MiB only.
- `file`: the [file metadata object](../../output/record-schema.md#file-metadata-object) of `extensions.json`. For a symbolic link or another entry that is not a regular file, the object comes from the `lstat` of the entry (source `lstat`), and `symlink_target` keeps the link text. Kangal does not read such an entry. After a read or parse failure of a regular file, the object comes from the `fstat` of the opened file (source `fstat`). When no stat is available, the source is `not_observed`.

The record uses the time at which the run starts as `event_time` and `collected`, with `collection_time (source error)`. `username` is empty.

### `excluded_entry`

One record for each path that macOS protects. Kangal uses the rules in [Paths that macOS protects](../../output/status-record.md#paths-that-macos-protects) after EPERM at these steps:

- The `stat` of a `~/.vscode/extensions` root. `data.read_error` is `stat: <error>`.
- The open of a root for its listing. `data.read_error` is `read_dir: <error>`.
- The open of an `extensions.json` file. `data.read_error` is `read: <error>`. The record keeps `data.file`, the [file metadata object](../../output/record-schema.md#file-metadata-object) of the file.

`data.path` is the denied path. When Kangal cannot read the file flags of that path and the home has the `UF_DATAVAULT` flag, `data.path` is the home. A data vault counts in `data_vaults_excluded`. Another protected path counts in `protected_by_macos_excluded`. `data.reason` gives the rule.

`data.uf_datavault` is `true` or `false`. It is `null` when Kangal could not read the file flags, and `data.uf_datavault_error` then gives the cause. `username` is empty. Such a path does not set `partial`. It has no `collection_error` record and no `source_errors` entry.

Without root or Full Disk Access, EPERM stays a `collection_error` record. That record has `data.uf_datavault_error` when Kangal could not read the flags. A listing that fails after the open also stays a `collection_error` record.

### `collection_status`

The module ends with one standard status record. See [Status record](../../output/status-record.md) for the standard fields. This module adds:

- `homes_count`: the number of candidate home directories.
- `extensions_emitted`: the number of extension records.
- `artifacts_excluded`: the number of extensions roots and `extensions.json` files that do not exist. A root that is not a directory also counts here.
- `manifest_errors`: the number of `package.json` files that Kangal cannot read. Each one also gives an issue of kind `manifest` and an extension record with `evidence_partial: true`. A value above 0 sets `partial`.
- `manifest_unparsed_count`: the number of `package.json` files that Kangal reads but cannot parse. The extension record keeps the raw bytes, so these files do not set `partial`.
- `manifest_not_regular_skipped`: the number of `package.json` entries that are a symbolic link or another entry that is not a regular file. Kangal does not read them. Each one gives an issue of kind `manifest_not_regular` and an extension record with `evidence_partial: true`. A value above 0 sets `partial`.
- `manifest_truncated_skipped`: the number of `package.json` files that are larger than the read limit of 8 MiB. Each one gives an issue of kind `manifest_truncated` and an extension record that keeps the first 8 MiB. A value above 0 sets `partial`.
- `data_vaults_excluded` and `protected_by_macos_excluded`: paths that macOS protects. Each one is also an `excluded_entry` record. These counters are always present, also when they are 0. They do not set `partial`.

## Data formatting

The module copies all manifest keys into `data`, then adds the fields described below.
Other source keys keep their names and decoded JSON values.
Collector assignments replace source values with the same names. The one exception is a top-level `file` key: its value is kept in `data.manifest_file_key`.
Index matching is case-sensitive and uses `identifier.id` with the computed extension identifier.

A matching index entry replaces both `vscode_metadata` and `__metadata` with the same full object.
It replaces `version_index` only when the index version is a string.
It replaces `vscode_installed_timestamp` only when the parsed installed time is nonzero.
Without these assignments, same-name manifest values can stay with any JSON type.
The types below distinguish these source values from collector values.

The module interprets numeric `metadata.installedTimestamp` values as Unix milliseconds.
It formats derived times as UTC RFC3339Nano strings.
When the stat of the extension directory fails, `data.file` has source `not_observed`. The `event_time` of an extension record then uses the zero time, `0001-01-01T00:00:00Z`.

## Field reference

### `username`

**Source:** Derived — filesystem ownership

The directory owner name. The value is an empty string if file metadata or account-name lookup fails.

### `event_time`

**Source:** Derived — `extensions.json.metadata.installedTimestamp`, `data.file.birth_time` or `data.file.modified_time`

Canonical event timestamp. Precedence:

1. Installed timestamp from `extensions.json.metadata.installedTimestamp` when present
2. Directory creation time
3. Directory modification time

Emitted in UTC RFC3339/RFC3339Nano.

These directory times do not prove an installation event. Copying, moving or replacing a directory can change them.

### `event_time_desc`

**Source:** Derived

Describes which timestamp was used for `event_time`. One of:

- "vscode installed timestamp"
- "directory creation time"
- "directory modification time"

For a record with `manifest_error`, unavailable directory timestamps are omitted. If both are unavailable, `event_time` equals `collected` and `event_time_desc` is `collection_time (directory timestamps unavailable)`.

### `data.path_installed`

**Source:** Derived — filesystem path

Absolute path to the extension directory on disk.

### `data.file`

**Source:** Directory metadata (`os.Stat`)

Always. The [file metadata object](../../output/record-schema.md#file-metadata-object) of the extension directory. The stat follows a symbolic link to the extension directory, so the object then describes the link target, and its source is `stat` (an `os.Stat` of the path, not an `lstat`). When the stat fails, the source is `not_observed`. A manifest top-level `file` key does not replace this object; its value is in `data.manifest_file_key`.

### `data.manifest_file_key`

**Source:** `package.json` top-level `file` key

Only when `package.json` has a top-level `file` key: its value, with its JSON type. `data.file` is the file metadata object, so the manifest value moves to this key.

### `data.extension_id`

**Source:** Derived — computed

The VS Code extension identifier. Computed as `publisher.name` from `package.json` when available; otherwise inferred from the directory name prefix before the trailing `-<version>` if it contains a dot.

### `data.version_pkg`

**Source:** package.json - `version`

The extension version declared in `package.json`.

### `data.version_index`

**Source:** extensions.json - `version`

A string from the matching index entry when its `version` is a string. Otherwise Kangal can keep a same-name manifest value.

### `data.vscode_installed_timestamp`

**Source:** extensions.json - `metadata.installedTimestamp`

A UTC RFC3339Nano string from the matching index timestamp when parsing gives a nonzero time. Otherwise Kangal can keep a same-name manifest value.

### `data.__metadata`

**Source:** extensions.json - full entry

With a matching index entry, this is an object identical to `vscode_metadata`. It keeps all source keys, including `identifier`, `relativeLocation`, and `metadata` (e.g., `source`, `publisherDisplayName`, `installedTimestamp`).

### `data.vscode_metadata`

**Source:** extensions.json - full entry

The full matching index object. Kangal keeps other source keys unchanged. Known keys include `identifier`, `relativeLocation`, and `metadata` (e.g., `source`, `publisherDisplayName`).

### `data.manifest_error`

**Source:** Derived

Present only when Kangal cannot read or parse `package.json`. The text is `read: <error>` or `parse: <error>`. Kangal reads `package.json` only when it is a regular file, and reads at most 8 MiB of it. The record then has only the directory fields (`path_installed`, `file`, `extension_id`), `manifest_file` and the fields below. `extension_id` comes from the directory name. The record has no index enrichment, and `event_time` is the directory creation or modification time. If both times are unavailable, it uses `collected` with `event_time_desc: collection_time (directory timestamps unavailable)`.

### `data.manifest_raw`

**Source:** package.json - the full file

Present only when `package.json` does not parse. The raw file content, unchanged, as a string. When the content is not valid UTF-8, the record has `manifest_raw_base64` (the standard base64 encoding of the bytes) instead.

### `data.manifest_base64`

**Source:** package.json - the first 8 MiB

Present only when `package.json` is larger than the read limit of 8 MiB. The first 8 MiB of the file, as standard base64. The record also has these fields:

- `manifest_sha1`: the SHA-1 hex digest of the bytes that Kangal kept.
- `manifest_original_length`: the number of bytes that Kangal kept.
- `manifest_file_size`: the file size in bytes, or the number of bytes that Kangal saw when the file grew during the read. `manifest_file.logical_size` is the size from the `fstat`. It is a read-limit diagnostic beside the [file metadata object](../../output/record-schema.md#file-metadata-object), not a key of it, and can differ from the `logical_size` of that object.
- `manifest_truncated`: `true`.
- `skip_reason`: a sentence that gives the read limit.

### `data.manifest_file`

**Source:** `package.json` metadata

Present only with `manifest_error`. The [file metadata object](../../output/record-schema.md#file-metadata-object) of `package.json`. For a symbolic link or another entry that is not a regular file, such as a FIFO, the object comes from the `lstat` of the entry (source `lstat`), and `symlink_target` keeps the link text. Kangal does not read such an entry or its target. After a read or parse failure of a regular file, the object comes from the `fstat` of the opened file (source `fstat`). When no stat is available, the source is `not_observed`.

### `data.evidence_partial`

**Source:** Derived

`true` when Kangal cannot read all of `package.json`. This includes an entry that is not a regular file and a file above the read limit. The record then has no parsed manifest data.

### `data.publisher`

**Source:** package.json - `publisher`

Publisher name from the extension manifest.

### `data.name`

**Source:** package.json - `name`

Extension name from the manifest.

### `data.displayName`

**Source:** package.json - `displayName`

Human-readable display name from the manifest, when provided.

### `data.description`

**Source:** package.json - `description`

Extension description from the manifest.

### `data.activationEvents`

**Source:** package.json - `activationEvents`

Array of activation events that trigger the extension, as declared in the manifest.

### `data.contributes`

**Source:** package.json - `contributes`

Contributions the extension makes to VS Code (views, commands, languages, etc.) as declared in the manifest.

## Example output

This illustrative record corrects the earlier example structure. The `data.file` object is from a live run on 2026-11-24, with the user name, `uid` and paths changed.

```json
{
  "module": "vscode_extensions",
  "category": "apps",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2025-11-13T14:39:43.735669Z",
  "event_time": "2024-11-28T11:01:07.161Z",
  "event_time_desc": "vscode installed timestamp",
  "source_path": "/Users/john.doe/.vscode/extensions/clemenspeters.format-json-1.0.3",
  "data": {
    "__metadata": {
      "identifier": {
        "id": "ClemensPeters.format-json"
      },
      "version": "1.0.3",
      "metadata": {
        "hasPreReleaseVersion": false,
        "id": "4c6c3577-adb4-4059-8588-3a1be7883e98",
        "installedTimestamp": 1732791667161,
        "isApplicationScoped": false,
        "isPreReleaseVersion": false,
        "pinned": false,
        "preRelease": false,
        "publisherDisplayName": "Clemens Peters",
        "publisherId": "8d7d8b28-8993-4047-8b3d-42ba5ead02bb",
        "size": 2709248,
        "source": "gallery",
        "targetPlatform": "undefined"
      }
    },
    "activationEvents": [
      "onCommand:extension.formatJSON"
    ],
    "author": {
      "name": "Clemens Peters"
    },
    "categories": [
      "Formatters"
    ],
    "contributes": {
      "commands": [
        {
          "command": "extension.formatJSON",
          "title": "Format JSON"
        }
      ]
    },
    "description": "Convert file to file type json and format content.",
    "devDependencies": {
      "@types/mocha": "^2.2.32",
      "@types/node": "^14.14.6",
      "@types/vscode": "^1.44.0",
      "mocha": "^2.3.3",
      "typescript": "^4.0.5",
      "vsce": "^2.15.0"
    },
    "displayName": "JSON formatter",
    "engines": {
      "vscode": "^1.44.0"
    },
    "extension_id": "ClemensPeters.format-json",
    "file": {
      "path": "/Users/john.doe/.vscode/extensions/clemenspeters.format-json-1.0.3",
      "source": "stat",
      "object_type": "directory",
      "mode": 16877,
      "access_mask": 493,
      "uid": 501,
      "gid": 20,
      "owner_user": "john.doe",
      "owner_group": "staff",
      "device": 16777231,
      "inode": 11530945,
      "link_count": 11,
      "logical_size": 352,
      "flags": 0,
      "stat_generation": 0,
      "write_generation": null,
      "modified_time": "2024-11-28T11:01:07.182730288Z",
      "modified_time_raw": "1732791667.182730288",
      "changed_time": "2024-11-28T11:01:07.190588799Z",
      "changed_time_raw": "1732791667.190588799",
      "accessed_time": "2024-11-28T11:01:07.191198262Z",
      "accessed_time_raw": "1732791667.191198262",
      "birth_time": "2024-11-28T11:01:07.163831492Z",
      "birth_time_raw": "1732791667.163831492"
    },
    "galleryBanner": {
      "color": "#C80000",
      "theme": "dark"
    },
    "homepage": "https://github.com/clemenspeters/vscode-extension-format-json/blob/master/README.md",
    "icon": "images/icon.png",
    "license": "ISC",
    "main": "./out/extension",
    "name": "format-json",
    "path_installed": "/Users/john.doe/.vscode/extensions/clemenspeters.format-json-1.0.3",
    "publisher": "ClemensPeters",
    "repository": {
      "type": "git",
      "url": "https://github.com/clemenspeters/vscode-extension-format-json.git"
    },
    "scripts": {
      "compile": "tsc -watch -p ./",
      "vscode:prepublish": "tsc -p ./"
    },
    "version": "1.0.3",
    "version_pkg": "1.0.3",
    "vscode_installed_timestamp": "2024-11-28T11:01:07.161Z",
    "vscode_metadata": {
      "identifier": {
        "id": "ClemensPeters.format-json"
      },
      "version": "1.0.3",
      "metadata": {
        "hasPreReleaseVersion": false,
        "id": "4c6c3577-adb4-4059-8588-3a1be7883e98",
        "installedTimestamp": 1732791667161,
        "isApplicationScoped": false,
        "isPreReleaseVersion": false,
        "pinned": false,
        "preRelease": false,
        "publisherDisplayName": "Clemens Peters",
        "publisherId": "8d7d8b28-8993-4047-8b3d-42ba5ead02bb",
        "size": 2709248,
        "source": "gallery",
        "targetPlatform": "undefined"
      }
    },
    "version_index": "1.0.3"
  },
  "tool": "kangal",
  "tool_version": "0.1.0",
  "collection_id": "00000000-0000-4000-8000-000000000001"
}
```

**Status example provenance:** Built from a test fixture run, with the host name, paths and times replaced. It is not a collection result from a live host.

A `collection_error` record for an `extensions.json` that Kangal cannot parse:

```json
{
  "module": "vscode_extensions",
  "category": "apps",
  "collection_id": "00000000-0000-4000-8000-000000000001",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-11-20T17:15:05.69311Z",
  "event_time": "2026-11-20T17:15:05.69311Z",
  "event_time_desc": "collection_time (source error)",
  "source_path": "/Users/john.doe/.vscode/extensions/extensions.json",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "content_base64": "e25vdCBqc29u",
    "content_original_length": 9,
    "content_sha1": "99ffcc7492ed2d680241c50826f969576126fea6",
    "error": "parse: invalid character 'n' looking for beginning of object key string",
    "path": "/Users/john.doe/.vscode/extensions/extensions.json",
    "record_kind": "collection_error",
    "source": "/Users/john.doe/.vscode/extensions/extensions.json"
  }
}
```

The status record of the same run:

```json
{
  "module": "vscode_extensions",
  "category": "apps",
  "collection_id": "00000000-0000-4000-8000-000000000001",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-11-20T17:15:05.69311Z",
  "event_time": "2026-11-20T17:15:05.69311Z",
  "event_time_desc": "collection_time (status record)",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "artifacts_excluded": 0,
    "data_vaults_excluded": 0,
    "evidence_partial_emitted": 0,
    "extensions_emitted": 1,
    "homes_count": 1,
    "manifest_errors": 0,
    "manifest_not_regular_skipped": 0,
    "manifest_truncated_skipped": 0,
    "manifest_unparsed_count": 0,
    "partial": true,
    "protected_by_macos_excluded": 0,
    "record_kind": "collection_status",
    "records_emitted": 2,
    "source_errors": {
      "/Users/john.doe/.vscode/extensions/extensions.json": "parse: invalid character 'n' looking for beginning of object key string"
    },
    "source_issue_count": 0,
    "termination": "completed"
  }
}
```

## References

[^manifest]: [Visual Studio Code, Extension Manifest](https://code.visualstudio.com/api/references/extension-manifest) — manifest fields and declared extension functions.
