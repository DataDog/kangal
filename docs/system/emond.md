---
alpha: true
---
# Emond (Event Monitor)

**Category**: System<br>
**Evidence type**: Directory enumeration + plist (rule files) + client markers<br>
**Default paths**: `/etc/emond.d/rules`, `/private/var/db/emondClients`<br>
**Source code**: `internal/modules/system/emond.go`<br>
**Last updated**: 2026-10-22

## Description

### Evidence context

Emond rule files and client markers can help investigate persistence.[^1][^2] They do not prove that the daemon exists or ran an action. Missing directories show only the collection-time result.

### What Kangal collects

Kangal collects entries below the rule and client directories, including nested entries. It keeps rule content and metadata; symbolic links and non-regular files have metadata only. Read caps and errors identify missing content.

## Record kinds

### `file`

One entry under a rule or client directory. `source_type` is `rule_file` or `client_marker`. A directory below the depth limit of 16 levels also has a file record, with `skip_reason` and `evidence_partial: true`.

### `collection_error`

One directory that Kangal could not read. The cause is a read failure, a subdirectory that disappeared during the walk, or a configured path that is not a directory. The record has the standard shape of the [status record section](../ARCHITECTURE.md#status-record): `source` and `path` (the directory) and `error`. The error text starts with the stage: `lstat: …` or `read_dir: …`. Each record also has an entry in the status `source_errors`.

### `excluded_entry`

One configured directory that is a symbolic link. Kangal does not follow it by design, because `os.ReadDir` would otherwise traverse the link target and mislabel it as emond content. The record has `path` and `reason`; the reason names the link target. It does not set `partial`.

### `collection_status`

The last record of each run uses the standard fields of the [status record](../ARCHITECTURE.md#status-record). The counters show which sources the run checked, so an empty result with `partial: false` is a clean result.

This module adds: `rules_dirs`, `clients_dirs`, `dirs_scanned_count`, `dirs_excluded`, `symlink_dirs_excluded`, `subdirs_recursed_count`, `rule_files_emitted`, `client_markers_emitted`, `symlinks_count`, `read_errors`, `depth_limit_skipped`, `error_records_emitted` and `plist_unparsed_count`. The [field reference](#field-reference) describes each field.

The module adds three issue kinds to `source_issues`. `read` is an entry that Kangal could not stat or read. `file_truncated` is a file larger than the 4 MiB read cap. `max_depth` is a directory below the depth limit. Each one sets `partial`.

## Data formatting

- **Rule plist** (`data.plist`): the entire decoded plist tree is preserved. A top-level `<array>` is emitted as a JSON array (with `data.rule_count`); a top-level `<dict>` as a JSON object. Scalar top-level values are also possible. Decoded `<data>` blobs become an object with `length`, `sha1` (whole blob), and `base64` (capped at 256 KiB with `truncated: true` when exceeded). `<date>` values are emitted as RFC3339Nano UTC strings.
- **File content** (`data.content_*`): present whenever content was successfully read. `content_sha1` and `content_size` accompany the content. A record has no `content_*` fields when Kangal did not read the content. Such a record has `read_error` set: symlinks, non-regular files, or read failures. UTF-8 content (XML plists, text) is emitted verbatim in `content_raw`; binary content (binary plists) is emitted as `content_base64` with `content_binary: true`. When a file exceeds the read cap, `content_truncated: true` is set and the hash/content cover only the captured prefix.
- **Timestamps**: `event_time`, and `file.mod_time` / `file.birth_time`, are RFC3339Nano UTC.

Forensic considerations:

- Rule action commands and arguments may reference attacker-controlled binaries or payloads; treat parsed `plist` content as untrusted and potentially sensitive.
- Review rule and client records together. These records do not show whether the daemon ran the actions.
- File `event_time` is the rule/marker creation time (birth time) when available, else the modification time. Use it to put the persistence mechanism on the incident timeline.
- Use the file counts and all errors to check coverage. `dirs_scanned_count > 0` alone does not show an empty configuration.
- Binary plist rules and non-UTF-8 content are preserved faithfully as base64; oversized files are captured up to a 4 MiB cap with `content_truncated: true`.

## Field reference

### `event_time`

**Source:** Derived — file birth time (creation), falling back to modification time.

The creation time of the rule/marker file on disk. Use it to put the persistence artifact on the timeline. For the status, `collection_error` and `excluded_entry` records this is the collection time. If entry metadata is unavailable, the partial record also uses collection time.

### `event_time_desc`

**Source:** Derived.

Human-readable description of `event_time` (`file creation time`, `file modification time`, `collection time (entry metadata unavailable)`, `collection_time (source error)`, `collection_time (excluded entry)` or `collection_time (status record)`).

### `data.source_type`

**Source:** Derived.

`rule_file` (entry under a rules directory) or `client_marker` (entry under a clients directory). The `collection_error`, `excluded_entry` and status records do not include this key.

### `data.record_kind`

**Source:** Derived.

The record type. It has one of these values:

- `file`: a rule or marker record.
- `collection_error`: a directory that Kangal could not read.
- `excluded_entry`: a configured directory that is a symbolic link.
- `collection_status`: the status record.

**file conditions**

Symbolic links and non-regular files have metadata only. Read failures produce partial records. A metadata failure keeps the path and error but has no `file` object.[^implementation]

**collection_status conditions**

Zero relevant file counts with `partial: false` support an empty result for the configured paths. Missing paths do not prove daemon removal. Status time dates collection, not a source event.[^implementation]

### `data.path`

**Source:** Derived — absolute path of the enumerated entry.

The artifact's location as scanned (before symlink resolution).

### `data.canonical_source_path`

**Source:** Derived — `filepath.EvalSymlinks(path)` when resolution succeeds (falls back to `path` on error).

The symlink-resolved real path, used for de-duplication. Kangal includes this field only when entry metadata is available. For symlink entries this is the symlink path itself (the target is not resolved).

### `data.rule_name`

**Source:** Derived — base name of a rule file.

File name of the rule plist (e.g. `SampleRules.plist`). Present on `rule_file` records.

### `data.client_name`

**Source:** Derived — base name of a client marker.

The client identifier whose presence arms the emond daemon (e.g. `com.apple.emondClient.startupItem`). Present on `client_marker` records.

### `data.file`

**Source:** Filesystem `lstat`/`stat`.

Kangal includes this field only when entry metadata is available. File metadata object: `path`, `mode`, `size`, `uid`, `gid`, `owner_user`, `owner_group`, `mod_time`, `birth_time`, `hostname`, and `symlink_target` (symlinks only).

### `data.content_raw`

**Source:** Rule/marker file bytes.

Captured file content when valid UTF-8 (XML plist rules, text). The complete rule content requested for analysis.

### `data.content_base64`

**Source:** Rule/marker file bytes.

Base64 of the file content, emitted instead of `content_raw` when the bytes are not valid UTF-8 (binary plists). Accompanied by `content_binary: true`.

### `data.content_binary`

**Source:** Derived.

`true` when file content was non-UTF-8 and therefore emitted as `content_base64` rather than `content_raw`.

### `data.content_sha1`

**Source:** Derived — SHA1 of the captured content.

Integrity hash of the file content. Covers only the captured prefix when `content_truncated` is set.

### `data.content_size`

**Source:** Captured file content

Number of captured content bytes.

### `data.content_truncated`

**Source:** Derived.

`true` when the file exceeded the 4 MiB read cap; hash and content cover only the captured prefix. The record then also has `evidence_partial: true`, and the status has a `file_truncated` issue.

### `data.plist`

**Source:** Rule file — full decoded property list.

The complete, dynamically-parsed rule structure (every key/element preserved). Present on `rule_file` records whose content decoded successfully. Nested `<data>`/`<date>` values are formatted as described in [Data formatting](#data-formatting).

Fields below occur only with their parent object. A metadata failure has no `canonical_source_path`, name, or `file` object.

The source `data.plist` keeps every source key, including unknown keys. Common rule keys include `name`, `enabled`, `eventTypes`, and `actions`. Within each normalised `<data>` blob object, these keys apply:

### `data.rule_count`

**Source:** Derived — number of rules in the decoded plist.

Set to the element count when the rule file's top-level plist is an array, or `1` when the top level is a single rule dictionary. Absent when the top-level plist is some other type (an unexpected shape is logged at `Debug`).

### `data.plist_error`

**Source:** Derived — plist decoder error.

Present on a `rule_file` record when the content could not be decoded as a plist. The raw content is still captured in `content_raw`/`content_base64`; `data.plist` is absent. The status counts these records in `plist_unparsed_count`. No evidence is lost, so they do not set `partial`.

### `data.integrity_issues`

**Source:** Derived.

Kangal includes this field only when signals exist. List of integrity signals, e.g. `symbolic_link`, `non_regular_file`, or `opened_file_*_mismatch` (lstat vs. post-open fstat divergence).

### `data.read_error`

**Source:** Derived.

Reason Kangal did not read the content (symbolic link, non-regular file, or I/O error). Kangal still emits the record with the available metadata, so it never loses the path. An I/O error or a failed stat also sets `evidence_partial: true` and adds a `read` issue. A symbolic link or a non-regular file has metadata only by design, so its record has no `evidence_partial`.

### `data.skip_reason`

**Source:** Derived.

Why Kangal did not read a directory below the depth limit of 16 levels. Only the file record of such a directory has this field. The record also has `evidence_partial: true`.

### `data.evidence_partial`

**Source:** Derived.

`true` on a record whose evidence is incomplete. This is an entry that Kangal could not stat or read, a file larger than the read cap, or a directory below the depth limit. Other records do not include this field. The status counts these records in `evidence_partial_emitted`.

### `data.rules_dirs`

**Source:** Derived — resolved target directories (status record).

Only status records contain these lists.

### `data.clients_dirs`

**Source:** Derived — resolved target directories (status record).

Only status records contain these lists.

### `data.dirs_scanned_count`

**Source:** Derived — counters (status record).

Number of configured target roots read. On a finished scan, this count plus `dirs_excluded`, `symlink_dirs_excluded` and the root `collection_error` records equals the number of configured roots.

### `data.dirs_excluded`

**Source:** Derived — counters (status record).

Number of configured target roots that do not exist. An absent root is the usual clean case and does not set `partial`. A subdirectory that disappears during the walk gives a `collection_error` record instead.

### `data.subdirs_recursed_count`

**Source:** Derived — counters (status record).

Number of subdirectory descent attempts. A failure after descent can give a `collection_error` record.

### `data.symlink_dirs_excluded`

**Source:** Derived — counters (status record).

Number of configured directories that are symbolic links. Each one has an `excluded_entry` record. A value above 0 does not set `partial`.

### `data.depth_limit_skipped`

**Source:** Derived — counters (status record).

Number of directories below the depth limit of 16 levels. Kangal does not read them. Each one has a file record with `skip_reason` and `evidence_partial: true`, and a `max_depth` issue. A value above 0 sets `partial`.

### `data.rule_files_emitted`

**Source:** Derived — per-source counters (status record).

Number of processed non-directory entries from rule roots, after deduplication. This includes symlinks and other non-regular entries.

### `data.client_markers_emitted`

**Source:** Derived — per-source counters (status record).

Number of processed non-directory entries from client roots, after deduplication. This includes symlinks and other non-regular entries.

### `data.symlinks_count`

**Source:** Derived — per-source counters (status record).

Number of processed symlink entries. Kangal keeps their metadata and does not read their content.

### `data.read_errors`

**Source:** Derived — per-source counters (status record).

Number of entry-stat failures and regular-file read failures. Each one has a `read` issue. Entries collected with metadata only do not increase this count. A value above 0 sets `partial`.

### `data.error_records_emitted`

**Source:** Derived — counters (status record).

Number of `collection_error` records.

### `data.plist_unparsed_count`

**Source:** Derived — per-source counters (status record).

Number of rule-file plist decode failures. Each record keeps its raw content, so this count does not set `partial`.

### `data.source`

**Source:** Directory enumeration (`collection_error` record).

The directory that Kangal could not read. The same path is a key in the status `source_errors` map.

### `data.error`

**Source:** Directory enumeration (`collection_error` record).

Failure description. It starts with the stage. `lstat` means that the directory disappeared during the walk, or that a configured path is not a directory. `read_dir` means that the directory exists but Kangal cannot read it.

### `data.reason`

**Source:** Directory enumeration (`excluded_entry` record).

Why Kangal left the directory out, with the symbolic link target.

### `data.file.path`

**Source:** Rule file, client entry or Kangal derivation

Filesystem path.

### `data.file.mode`

**Source:** Rule file, client entry or Kangal derivation

File permission bits in octal.

### `data.file.size`

**Source:** Rule file, client entry or Kangal derivation

File size in bytes.

### `data.file.uid`

**Source:** Rule file, client entry or Kangal derivation

Owner user ID.

### `data.file.gid`

**Source:** Rule file, client entry or Kangal derivation

Owner group ID.

### `data.file.owner_user`

**Source:** Rule file, client entry or Kangal derivation

Owner name; empty if name lookup fails.

### `data.file.owner_group`

**Source:** Rule file, client entry or Kangal derivation

Group name; empty if name lookup fails.

### `data.file.hostname`

**Source:** Rule file, client entry or Kangal derivation

Host name at collection.

### `data.file.mod_time`

**Source:** Rule file, client entry or Kangal derivation

Filesystem modification time, RFC3339Nano UTC.

### `data.file.birth_time`

**Source:** Rule file, client entry or Kangal derivation

Filesystem creation time, only when available.

### `data.file.symlink_target`

**Source:** Rule file, client entry or Kangal derivation

Link text, only when available.

### `data.plist.<binary_value>.length`

**Source:** Rule file, client entry or Kangal derivation

Full decoded blob length in bytes.

### `data.plist.<binary_value>.sha1`

**Source:** Rule file, client entry or Kangal derivation

SHA-1 of the full decoded blob.

### `data.plist.<binary_value>.base64`

**Source:** Rule file, client entry or Kangal derivation

Full blob, or the first 256 KiB when truncated.

### `data.plist.<binary_value>.truncated`

**Source:** Rule file, client entry or Kangal derivation

Only true when the blob exceeds 256 KiB.

### `data`

**Source:** Module output

Fields for the indicated record kind.

## Retention period

emond rules and client markers persist on disk indefinitely until removed. There is no automatic expiry; their presence is the artifact.

## Example output

The file example shows selected fields. Live-test notes for the file example are not available. Raw bytes, size and hash are not shown.

```json
{
    "module": "emond",
    "category": "system",
    "collection_id": "137add8f-ef1b-4994-8db3-0666df8fef3f",
    "hostname": "john-mac",
    "username": "root",
    "collected": "2026-06-10T08:25:20.925355Z",
    "event_time": "2026-06-10T08:25:02.160884971Z",
    "event_time_desc": "file creation time",
    "source_path": "/etc/emond.d/rules/sample.plist",
    "tool": "kangal",
    "tool_version": "dev",
    "data": {
        "source_type": "rule_file",
        "record_kind": "file",
        "path": "/etc/emond.d/rules/sample.plist",
        "canonical_source_path": "/private/etc/emond.d/rules/sample.plist",
        "rule_name": "sample.plist",
        "rule_count": 1,
        "file": {
            "path": "/etc/emond.d/rules/sample.plist",
            "mode": "0644",
            "uid": 0,
            "gid": 0,
            "owner_user": "root",
            "owner_group": "wheel",
            "mod_time": "2026-06-10T08:25:02.163427452Z",
            "birth_time": "2026-06-10T08:25:02.160884971Z",
            "hostname": "john-mac"
        },
        "plist": [
            {
                "name": "persistence",
                "enabled": true,
                "eventTypes": [
                    "startup"
                ],
                "actions": [
                    {
                        "type": "RunCommand",
                        "command": "/usr/bin/touch",
                        "user": "root",
                        "arguments": [
                            "/tmp/emond_pwned"
                        ]
                    }
                ]
            }
        ]
    }
}
```

**Status excerpt:** A live run on 2026-11-20, anonymised. Neither directory exists, so the run is a clean, empty result.

```json
{
    "module": "emond",
    "category": "system",
    "hostname": "john-mac",
    "username": "",
    "collected": "2026-11-20T17:24:51.868848Z",
    "event_time": "2026-11-20T17:24:51.868848Z",
    "event_time_desc": "collection_time (status record)",
    "tool": "kangal",
    "tool_version": "dev",
    "data": {
        "record_kind": "collection_status",
        "termination": "completed",
        "partial": false,
        "records_emitted": 0,
        "source_issue_count": 0,
        "evidence_partial_emitted": 0,
        "rules_dirs": ["/etc/emond.d/rules"],
        "clients_dirs": ["/private/var/db/emondClients"],
        "dirs_scanned_count": 0,
        "dirs_excluded": 2,
        "symlink_dirs_excluded": 0,
        "subdirs_recursed_count": 0,
        "rule_files_emitted": 0,
        "client_markers_emitted": 0,
        "symlinks_count": 0,
        "read_errors": 0,
        "depth_limit_skipped": 0,
        "error_records_emitted": 0,
        "plist_unparsed_count": 0
    }
}
```

## References

[^1]: [Xorrior, 2018, Leveraging Emond on macOS For Persistence](https://xorrior.com/emond-persistence/)
[^2]: [theevilbit, 2021, Beyond the good ol' LaunchAgents – emond](https://theevilbit.github.io/beyond/beyond_0023/)

[^implementation]: [Kangal emond implementation](https://github.com/DataDog/kangal/blob/main/internal/modules/system/emond.go) and [file metadata helper](https://github.com/DataDog/kangal/blob/main/internal/modules/system/shared.go).
