# Cursor extensions

**Category**: Apps<br>
**Evidence type**: Filesystem + JSON (`package.json`, `extensions.json`)<br>
**Default paths**: `~/.cursor/extensions` (and user-specific equivalents)<br>
**Source code**: `internal/modules/apps/ide/cursor.go`<br>
**Last updated**: 2026-11-25

## Description

### Evidence context

Cursor manifests contain extension identity and function information. They do not prove that the extension ran. The VS Code manifest reference explains shared fields; Cursor-specific meanings need further research.[^1]

### What Kangal collects

Kangal reads manifests from fixed `.cursor/extensions` roots and adds directory metadata and matching index entries.[^2] An unreadable source gives a `collection_error` record. The module ends with a `collection_status` record. Empty output can result from empty sources.

## Artifacts used

- `~/.cursor/extensions/<extension>/package.json`
- `~/.cursor/extensions/extensions.json`
- Directory metadata for `~/.cursor/extensions/<extension>`

## Record kinds

### Extension record

One extension directory: the manifest, directory metadata and available index enrichment. The record has no `record_kind`.[^2] When Kangal cannot read or parse the manifest, the record has `manifest_error` and the directory fields only. See [`data.manifest_error`](#datamanifest_error).

### `collection_error`

One record for each failed source. The run continues with the next source. Sources are home discovery, each `~/.cursor/extensions` root and each `extensions.json`. An absent root or an absent `extensions.json` is not a failure. A failed `package.json` is not a failed source: the extension record shows it. Fields:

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

- The `stat` of a `~/.cursor/extensions` root. `data.read_error` is `stat: <error>`.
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

The module copies the manifest object into `data`, then adds its own fields.
Kangal replaces same-name manifest values for `path_installed`, `file`, `extension_id`, and `version_pkg`.
Index-derived fields replace same-name manifest values only when their write conditions apply.
Otherwise, those manifest values stay unchanged, with their source JSON types.[^2]

Manifest fields can be strings, numbers, booleans, objects, arrays or null. Missing source keys stay missing unless Kangal adds them.
The JSON decoder uses floating-point numbers, so large source integers can lose precision.
Derived timestamps use UTC RFC3339Nano, without trailing fractional zeros that are not necessary.
When the stat of the extension directory fails, `data.file` has source `not_observed`.
Copying, moving or replacing a directory can change its timestamps; they do not show initial installation time.

Only the fixed extension roots are in scope. Hidden entries produce no record. An unreadable or invalid manifest gives an extension record with `manifest_error`. An unreadable or invalid index gives a `collection_error` record and adds no index-derived values.

Index identifiers must have the same case as the calculated identifier. If an identifier occurs more than once, the last entry wins.[^2]

The module follows a symbolic link to an extension directory. The directory metadata then describes the link target. It does not follow a `package.json` or an `extensions.json` that is a symbolic link.[^2]

## Field reference

### `module`

**Source:** Kangal module

Always `cursor_extensions`.

### `category`

**Source:** Kangal module

Always `apps`.

### `collection_id`

**Source:** Collection run

Always serialised; identifies the collection run.

### `hostname`

**Source:** Host name lookup

Always serialised; empty if lookup fails.

### `username`

**Source:** Directory owner UID lookup

Always serialised; empty if stat or name lookup fails. No numeric UID fallback. This does not identify the invoking user.

### `collected`

**Source:** Record creation time

UTC time when the helper creates the record.

### `event_time`

**Source:** Index timestamp or directory metadata

Uses the first available value: parsed index timestamp, directory birth time, then modification time. Zero time if all are unavailable.

### `event_time_desc`

**Source:** Timestamp selection

`cursor installed timestamp`, `directory creation time`, or `directory modification time`.

For a record with `manifest_error`, unavailable directory timestamps are omitted. If both are unavailable, `event_time` equals `collected` and `event_time_desc` is `collection_time (directory timestamps unavailable)`.

### `source_path`

**Source:** Selected extension directory

Directory path; can refer to a symlink.

### `tool`

**Source:** Kangal

Always `kangal`.

### `tool_version`

**Source:** Build version

Version of the collector.

### `data`

**Source:** `package.json` and Kangal enrichment

Kangal keeps manifest keys and nested values without a fixed schema. Source values keep their JSON types.[^1]

Known source keys include `engines`, `categories`, `repository`, and `license`. Kangal replaces same-name values only under the conditions below. A manifest can contain `record_kind`; the module does not interpret that source key.

### `data.path_installed`

**Source:** Selected directory path

Always; absolute extension directory path.

### `data.file`

**Source:** Directory metadata (`os.Stat`)

Always. The [file metadata object](../../output/record-schema.md#file-metadata-object) of the extension directory. The stat follows a symbolic link to the extension directory, so the object then describes the link target, and its source is `stat` (an `os.Stat` of the path, not an `lstat`). When the stat fails, the source is `not_observed`. A manifest top-level `file` key does not replace this object; its value is in `data.manifest_file_key`.

### `data.manifest_file_key`

**Source:** `package.json` top-level `file` key

Only when `package.json` has a top-level `file` key: its value, with its JSON type. `data.file` is the file metadata object, so the manifest value moves to this key.

### `data.extension_id`

**Source:** Manifest `publisher` and `name`, or directory name

Always; `publisher.name` when both source values are non-empty strings. Otherwise, directory prefix before the last hyphen, if it contains a dot; empty if no ID is available. Case stays unchanged.

### `data.version_pkg`

**Source:** Manifest `version`

Always; source string, or empty if the source value is missing or not a string.

### `data.version_index`

**Source:** Matched index entry `version`

Kangal writes it only when the matched index version is a string. Otherwise missing unless supplied by the manifest.

### `data.cursor_installed_timestamp`

**Source:** Matched index `metadata.installedTimestamp`

Kangal writes UTC RFC3339Nano when the numeric epoch-millisecond value parses to non-zero time. Otherwise missing unless supplied by the manifest.

### `data.cursor_metadata`

**Source:** Matched `extensions.json` entry

Kangal writes the full index object only when the identifier matches. Otherwise the field is missing unless the manifest supplies it.

The object can contain `identifier`, `version`, `location`, `relativeLocation`, `metadata`, and other source keys. Kangal keeps them unchanged.[^2] Cursor-specific meanings need further research.

### `data.__metadata`

**Source:** Matched `extensions.json` entry or manifest

On an identifier match, this is the same full object as `cursor_metadata`. Otherwise, any manifest value stays unchanged.

The object keeps all source keys, including unknown keys.[^2]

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

**Source:** `package.json.publisher`

Declared publisher; a non-empty string helps calculate the ID.

### `data.name`

**Source:** `package.json.name`

Declared extension name; a non-empty string helps calculate the ID.

### `data.version`

**Source:** `package.json.version`

Source version, before the separate string-only `version_pkg` value.

### `data.displayName`

**Source:** `package.json.displayName`

Display name from the manifest.

### `data.description`

**Source:** `package.json.description`

Description from the manifest.

### `data.activationEvents`

**Source:** `package.json.activationEvents`

Declared activation events; not proof that activation occurred.

### `data.contributes`

**Source:** `package.json.contributes`

Declared commands, views, languages and other contributions.

## Example output

Illustrative record; no current live provenance record is available. The shape of `data.file` is from a live run on 2026-11-24.

```json
{
  "module": "cursor_extensions",
  "category": "apps",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2025-11-13T14:39:43.735669Z",
  "event_time": "2024-11-28T11:01:07.161Z",
  "event_time_desc": "cursor installed timestamp",
  "source_path": "/Users/john.doe/.cursor/extensions/clemenspeters.format-json-1.0.3",
  "data": {
    "__metadata": {
      "identifier": {
        "id": "clemenspeters.format-json",
        "uuid": "4c6c3577-adb4-4059-8588-3a1be7883e98"
      },
      "version": "1.0.3",
      "location": {
        "$mid": 1,
        "path": "/Users/john.doe/.cursor/extensions/clemenspeters.format-json-1.0.3",
        "scheme": "file"
      },
      "relativeLocation": "clemenspeters.format-json-1.0.3",
      "metadata": {
        "installedTimestamp": 1732791667161,
        "pinned": false,
        "source": "gallery",
        "id": "4c6c3577-adb4-4059-8588-3a1be7883e98",
        "publisherId": "8d7d8b28-8993-4047-8b3d-42ba5ead02bb",
        "publisherDisplayName": "Clemens Peters",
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
    "extension_id": "clemenspeters.format-json",
    "file": {
      "path": "/Users/john.doe/.cursor/extensions/clemenspeters.format-json-1.0.3",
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
    "path_installed": "/Users/john.doe/.cursor/extensions/clemenspeters.format-json-1.0.3",
    "publisher": "clemenspeters",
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
    "cursor_installed_timestamp": "2024-11-28T11:01:07.161Z",
    "cursor_metadata": {
      "identifier": {
        "id": "clemenspeters.format-json",
        "uuid": "4c6c3577-adb4-4059-8588-3a1be7883e98"
      },
      "version": "1.0.3",
      "location": {
        "$mid": 1,
        "path": "/Users/john.doe/.cursor/extensions/clemenspeters.format-json-1.0.3",
        "scheme": "file"
      },
      "relativeLocation": "clemenspeters.format-json-1.0.3",
      "metadata": {
        "installedTimestamp": 1732791667161,
        "pinned": false,
        "source": "gallery",
        "id": "4c6c3577-adb4-4059-8588-3a1be7883e98",
        "publisherId": "8d7d8b28-8993-4047-8b3d-42ba5ead02bb",
        "publisherDisplayName": "Clemens Peters",
        "targetPlatform": "undefined"
      }
    },
    "version_index": "1.0.3"
  },
  "tool": "kangal",
  "tool_version": "0.1.0",
  "collection_id": "example-collection"
}
```

**Status example provenance:** Built from a test fixture run, with the host name, paths and times replaced. It is not a collection result from a live host.

A `collection_error` record for an `extensions.json` that Kangal cannot parse:

```json
{
  "module": "cursor_extensions",
  "category": "apps",
  "collection_id": "00000000-0000-4000-8000-000000000001",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-11-20T17:15:05.69311Z",
  "event_time": "2026-11-20T17:15:05.69311Z",
  "event_time_desc": "collection_time (source error)",
  "source_path": "/Users/john.doe/.cursor/extensions/extensions.json",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "content_base64": "e25vdCBqc29u",
    "content_original_length": 9,
    "content_sha1": "99ffcc7492ed2d680241c50826f969576126fea6",
    "error": "parse: invalid character 'n' looking for beginning of object key string",
    "path": "/Users/john.doe/.cursor/extensions/extensions.json",
    "record_kind": "collection_error",
    "source": "/Users/john.doe/.cursor/extensions/extensions.json"
  }
}
```

The status record of the same run:

```json
{
  "module": "cursor_extensions",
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
      "/Users/john.doe/.cursor/extensions/extensions.json": "parse: invalid character 'n' looking for beginning of object key string"
    },
    "source_issue_count": 0,
    "termination": "completed"
  }
}
```

## References

[^1]: [Visual Studio Code, Extension Manifest](https://code.visualstudio.com/api/references/extension-manifest) — shared manifest fields.
[^2]: [Cursor module](https://github.com/DataDog/kangal/blob/main/internal/modules/apps/ide/cursor.go) and [extension helper](https://github.com/DataDog/kangal/blob/main/internal/modules/apps/ide/common.go) — collection, field and timestamp rules.
