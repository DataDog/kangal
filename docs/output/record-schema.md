# Record schema

Module records use this schema. Kangal does not include `source_path` when a record has no source path. Kangal includes `level` and `message` only in `kangal_debug` records. Kangal always includes all other schema fields.

| Field | Description |
|---|---|
| `module` | Name of the module that produced the record (e.g. `safari_history`) |
| `category` | Top-level module category: the first directory under `internal/modules/`. This field always has the top-level value, for example `browser` for a `browser/chrome` module. See [categories and subcategories](../guide/modules-and-groups.md#categories-and-subcategories). |
| `collection_id` | ID for the collection run, shared across all records in a single execution. Kangal generates a UUID v4 by default, or uses the exact value supplied with `--collection-id`. |
| `hostname` | Hostname of the machine where collection ran |
| `username` | User account the artifact belongs to |
| `collected` | UTC timestamp of when the record was collected |
| `event_time` | The most forensically accurate timestamp for the artifact event |
| `event_time_desc` | Documents exactly which source field `event_time` was derived from (e.g. `"download finished time"`, `"artifact file mtime"`) |
| `source_path` | Path of the source artifact. Kangal does not include this field when a record has no source path. |
| `tool` | Always `kangal`. Distinguishes Kangal records from other tools in the same pipeline. |
| `tool_version` | Git hash derived version of the binary used |
| `level` | Only in `kangal_debug` records: the level of the log line, for example `debug`. Not included when the line is not valid JSON or when the value is empty or not a string. See [Debug log](../guide/output.md#debug-log). |
| `message` | Only in `kangal_debug` records: the message of the log line. Not included when the line is not valid JSON or when the value is empty or not a string. See [Debug log](../guide/output.md#debug-log). |
| `data` | All parsed artifact fields in a verbose, lossless representation |

The `event_time_desc` field is a first-class part of the schema — analysts should never have to guess what a timestamp means or trace it back to source code.

## File metadata object

Every fact that Kangal records about a file or folder on disk is in one object with the keys below. A module page names each object, for example `data.file` for the main file of a record and `data.<role>_file` for another file in the same record, and links to this section.

Where the object is:

- `data.file`: the main file of the record.
- `data.<role>_file`: another file of the same record. Each role has one name in all modules, for example `binary_file` (the file that a bundle or a service runs), `info_plist_file` (the `Info.plist` of a bundle), `receipt_file`, `bom_file`, `link_target_file` (the file at the end of a link), `entry_file` (a link entry that the module read through), `refused_component_file` (a path component that is a link that Kangal did not follow), `post_read_file` (a stat of the same path after a read, to see a change) and `observed_file` (the current identity in an integrity failure).
- Nested forms: `file` in each item of a list (for example `data.dylibs[].file`), `file` or `<role>_file` in a nested object (for example `data.source_entry.file`, `data.<x>_observation.refused_component_file`, `data.acquisition.files.<name>.file`, `data.database.file`, `data.source_store_aliases[].link_target_file`), and `data.filesystem_observation.metadata` (the walker object of a walker record; the only role whose key does not end in `file`).

A key of the form `<role>_file` holds a file metadata object; a few older boolean keys, such as `seen_in_file` in `cron_jobs` and `at_jobs`, are not objects. A path string has a key that ends in `_path`, for example `journal_path`.

Some keys stay beside the object:

- Link text of a path component that is not the file of the record, for example `data.symlink_target` on a `collection_error` or `excluded_entry` record of a refused component. The file object of the record keeps its own `symlink_target`.
- Read-limit sizes such as `content_file_size` or `plist_raw_file_size`, from a reader that still has a read limit. They are diagnostics of the read: the number of bytes that the module saw against its read limit. They can differ from `logical_size`, which is the `st_size` of the stat.
- Content hashes such as `content_sha1`. When the module hashed the whole file, the object also has the value as `sha1`.

Every key in the table is always present, except the keys that the table marks as conditional. When a value is not available, the value is `null`. A returned zero is a valid zero.

| Key | Type | Meaning |
|---|---|---|
| `path` | string | The path that Kangal observed. `null` only in an object that has no path. |
| `source` | string | The stat that gave the values: `fstat` (the descriptor that Kangal read), `fstatat` or `lstat` (no read, or a symbolic link; these do not follow a final link), `stat` (a stat of the path that follows symbolic links, so the values describe the file at the end of the link chain and `object_type` is never `symlink`), `walker` (the shared filesystem walker), or `not_observed` (no stat; all other keys are `null`). |
| `object_type` | string | `regular`, `directory`, `symlink`, `fifo`, `socket`, `char_device`, `block_device` or `other`. |
| `mode` | integer | The full `st_mode`, with the file type bits. |
| `access_mask` | integer | `st_mode` without the file type bits: the permission, setuid, setgid and sticky bits. |
| `uid`, `gid` | integer | The numeric owner and group. |
| `owner_user`, `owner_group` | string | The names of `uid` and `gid`, from a lookup that Kangal caches for the run. `null` when the lookup fails. A failed lookup does not make the record partial. |
| `device`, `inode` | integer | The file identity. Use them to join with `filesystem_timeline` records of the same host and volume: a `device` number is only valid on one host and while the volume is mounted, so the join does not work across hosts. The values can be larger than 2^53. A consumer that reads JSON numbers as 64-bit floats (for example JavaScript or `jq`) loses precision: read them as 64-bit integers or as strings. |
| `link_count` | integer | `st_nlink`. |
| `logical_size` | integer | `st_size`, in bytes. |
| `flags` | integer | `st_flags`. |
| `stat_generation` | integer | `st_gen`. |
| `write_generation` | integer | The Darwin write generation count. Only the walker gives it. On an object with a source other than `walker`, the value is always `null`. On a walker object, `null` means that the walker had no valid count (Darwin gives zero for no count). |
| `modified_time`, `modified_time_raw` | string | `st_mtimespec`. |
| `changed_time`, `changed_time_raw` | string | `st_ctimespec` (the last change of the inode). |
| `accessed_time`, `accessed_time_raw` | string | `st_atimespec`. |
| `birth_time`, `birth_time_raw` | string | `st_birthtimespec`. `null` when the volume gives no birth time. |
| `<name>_time_error` | string | Conditional. Only when the time is outside the years 0–9999 in UTC. The value is `"out of range"`, `<name>_time` is `null` and `<name>_time_raw` keeps the value. |
| `symlink_target` | string | Conditional. Only when `object_type` is `symlink`: the link text, read without following the link. `null` when Kangal could not read it. |
| `symlink_target_error` | string | Conditional. Only in a `symlink` object whose `symlink_target` is `null`: the readlink error text when Kangal tried a readlink and it failed, `"changed after lstat"` when the path was no longer the same link after the readlink, or `"not read"` only when Kangal did not try a readlink for that object. |
| `sha1` | string | Conditional. Only when the module hashed the whole content of the file that the object describes. A module key such as `content_sha1` or `executable_sha1` can have the same value. A hash of a prefix (a partial or truncated read) is never in the object; it stays in the module key. |

Each `<name>_time` is RFC 3339 in UTC with nanoseconds, for example `2023-11-14T22:13:23.4Z`. The number of fraction digits changes: Kangal removes trailing zeros, and a whole second has no fraction. Thus a string sort of `<name>_time` values does not always give time order. To sort or compare times, use `<name>_time_raw` as a number or parse `<name>_time` as a time. Each `<name>_time_raw` is the time as a signed decimal number of seconds since 1970-01-01 UTC, with nine fraction digits, for example `"1700000003.400000000"`. The raw value is exact for every time, also before 1970 and after the year 9999. A time before 1970 has a minus sign: 1.5 seconds before 1970 is `"-1.500000000"` (`<name>_time` is `1969-12-31T23:59:58.5Z`).

A time outside the years 0–9999 keeps only the raw value, for example:

```json
"modified_time": null,
"modified_time_raw": "253402300800.000000001",
"modified_time_error": "out of range"
```

`modified_time_raw` is not `modified_raw`. This object has a written exception to the field-name rule, so that all four times use one pattern.
