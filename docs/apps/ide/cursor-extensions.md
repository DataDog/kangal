---
alpha: true
---
# Cursor extensions

**Category**: Apps<br>
**Evidence type**: Filesystem + JSON (`package.json`, `extensions.json`)<br>
**Default paths**: `~/.cursor/extensions` (and user-specific equivalents)<br>
**Source code**: `internal/modules/apps/ide/cursor.go`<br>
**Last updated**: 2026-10-22

## Description

### Evidence context

Cursor manifests contain extension identity and function information. They do not prove that the extension ran. The VS Code manifest reference explains shared fields; Cursor-specific meanings need further research.[^1]

### What Kangal collects

Kangal reads manifests from fixed `.cursor/extensions` roots and adds directory metadata and matching index entries.[^2] Unreadable sources can produce no record. The module emits no terminal status. Empty output can result from empty or skipped sources.

## Artifacts used

- `~/.cursor/extensions/<extension>/package.json`
- `~/.cursor/extensions/extensions.json`
- Directory metadata for `~/.cursor/extensions/<extension>`

## Record kinds

### Extension record

One manifest that Kangal can read and parse, with directory metadata and available index enrichment. The module adds no discriminator or terminal status.[^2]

## Data formatting

The module copies the manifest object into `data`, then adds its own fields.
Kangal replaces same-name manifest values for `path_installed`, `dir_created`, `dir_modified`, `extension_id`, and `version_pkg`.
Index-derived fields replace same-name manifest values only when their write conditions apply.
Otherwise, those manifest values stay unchanged, with their source JSON types.[^2]

Manifest fields can be strings, numbers, booleans, objects, arrays or null. Missing source keys stay missing unless Kangal adds them.
The JSON decoder uses floating-point numbers, so large source integers can lose precision.
Derived timestamps use UTC RFC3339Nano, without trailing fractional zeros that are not necessary.
Unavailable directory times use `0001-01-01T00:00:00Z`.
Copying, moving or replacing a directory can change its timestamps; they do not show initial installation time.

Only the fixed extension roots are in scope. Hidden entries and unreadable or invalid manifests can produce no record. An unreadable or invalid index adds no index-derived values.

Index identifiers must have the same case as the calculated identifier. If an identifier occurs more than once, the last entry wins.[^2]

The module reads selected symlink targets. The path can name a link while metadata and content give information about its target.[^2]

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

### `data.dir_created`

**Source:** Directory birth time

Always; UTC RFC3339Nano, or zero-time string if unavailable.

### `data.dir_modified`

**Source:** Directory modification time

Always; UTC RFC3339Nano, or zero-time string if stat fails.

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

Illustrative record; no current live provenance record is available.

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
    "dir_created": "2024-11-28T11:01:07.163831492Z",
    "dir_modified": "2024-11-28T11:01:07.182730288Z",
    "displayName": "JSON formatter",
    "engines": {
      "vscode": "^1.44.0"
    },
    "extension_id": "clemenspeters.format-json",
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

## References

[^1]: [Visual Studio Code, Extension Manifest](https://code.visualstudio.com/api/references/extension-manifest) — shared manifest fields.
[^2]: [Cursor module](https://github.com/DataDog/kangal/blob/main/internal/modules/apps/ide/cursor.go) and [extension helper](https://github.com/DataDog/kangal/blob/main/internal/modules/apps/ide/common.go) — collection, field and timestamp rules.
