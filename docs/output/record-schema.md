# Record schema

Module records use this schema. Kangal does not include `source_path` when a record has no source path. Kangal always includes all other schema fields.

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
| `data` | All parsed artifact fields in a verbose, lossless representation |

The `event_time_desc` field is a first-class part of the schema — analysts should never have to guess what a timestamp means or trace it back to source code.
