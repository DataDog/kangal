# Modules and groups

Use `-m` with a group, a category or a module name. Separate the names with
commas, for example `-m live,browser`.

- Collect all modules in a group:

```bash
kangal collect -m system
```

## Groups

A group is a named set of modules for an investigation task:

| Group | Modules |
|---|---|
| `live` | Live system state, in this order: `process`, `network_connections`, `neighbor_cache`, `utmpx`. |
| `triage` | A first response. The group lists its modules in this order: first the `live` modules, then the `forensic/persistence` modules except `git_hooks` and `ide_automation`, then `install_history` and `firewall`, then `chrome_cookies`, `chrome_downloads`, `chrome_history`, `keychain_items`, `safari_downloads`, `safari_history` and `shell_history`. This list order does not set the start order. The scheduler sets the start order, so a live module can start after other modules. |
| `forensic/persistence` | Items that start code or content again without a new user action: at startup, at login, on a schedule, when an app starts, or through browser push. This group includes `git_hooks` and `ide_automation`. |
| `forensic/peripherals` | Attached devices, wireless devices, devices on the local network and open network connections: `connected_devices`, `wireless_devices`, `neighbor_cache` and `network_connections`. |
| `all` | All modules. This group includes the large-output modules. |

## Categories and subcategories

A category is the set of modules from one top-level source directory, for
example `browser` or `system`. The categories are `activity`, `ai`, `apps`,
`browser`, `cloud`, `communication`, `edr`, `execution`, `filesystem`,
`identity`, `logs`, `network`, `packages` and `system`. A category can have
subcategories, such as `apps/ide`, `browser/chrome` and `browser/safari`. A
subcategory is the set of modules from one subdirectory. `kangal list` shows
each subcategory under its category. You can use a category and a
subcategory with `-m`. The record field `category` always has the top-level
value, for example `browser` for a `browser/chrome` module.

## Short names

For a group or a category with a `/` in its name, you can also use the last
part of the name. For example, `-m chrome` is the same as
`-m browser/chrome`, and `-m persistence` is the same as
`-m forensic/persistence`.

- A full module name or a full group name always has priority over a short
  name.
- When two or more groups have the same last part, the short name is
  ambiguous. `kangal collect` and `kangal list` then stop with an error that
  names each full name. Use the full name.

`kangal list` shows the short name after the full name, for example
`browser/chrome  (-m chrome)`.

## List the groups and modules

`kangal list` shows an overview:

- **Groups**: each group, with its number of modules and its purpose. A
  group with a short name shows it before the purpose, for example
  `(-m persistence)`.
- **Categories**: each category, with the `-m` value and its modules. Each
  module has a one-line summary. The `-m` value is the short name when the
  category has one.

`kangal list <name>` shows the details of one name:

- For a group or a category: its purpose, and its modules with their
  summaries. A group other than `all` shows its modules in the group
  order. `all` and the categories show them in name order.
- For a module: its categories, its groups and its full description.

```bash
kangal list
kangal list triage
kangal list chrome
kangal list fsevents
```

An unknown name gives an error, and Kangal exits with status 1.

The output fits the terminal width. When stdout is not a terminal, the width
is 80 columns. Kangal wraps long summaries. It does not cut a module name.

### Colour

When stdout is a terminal, `kangal list` and the help (`--help`) use colour.
Kangal uses no colour in these conditions:

- The `NO_COLOR` environment variable has a value.
- `TERM` is `dumb`.
- stdout is not a terminal, for example a pipe or a file.


## Checks before collection

Before it collects, Kangal stops for these problems. It prints the error,
exits with status 1, and writes no output.

- A name in `-m` is not a module or a group. The error gives each unknown
  name. To see the module and group names, run `kangal list`. See
  [Groups](#groups).
- An item in `-m` is empty, for example in `-m triage,` or `-m ''`. Give a
  module or group name, or remove the extra comma.

## Modules with large output

These modules can produce large output. Each module page gives the
details: [FSEvents](../filesystem/fsevents.md),
[Unified Logs](../logs/unifiedlogs.md) and
[Filesystem Timeline](../filesystem/filesystem_timeline.md).

`kangal list` shows `!!!` after the group `all` and after each large-output
module. In one live run, `fsevents` wrote 113 million records,
`unifiedlogs` wrote 37 million records and `filesystem_timeline` wrote 11
million records. The next largest modules wrote 0.45 million records
(`codex_transcripts`) and 0.13 million records.

!!! warning "Large output"
    `fsevents`, `unifiedlogs` and `filesystem_timeline` can write tens of GB.
    Keep compression on (do not use `--no-compression`) or send the output
    with `--tcp`.


!!! warning "The `all` group includes the filesystem timeline"
    `filesystem_timeline` scans the live startup-disk namespace and emits one
    metadata record per observed path. A host can produce millions of records
    and tens of GB of output. Use an output target with enough free
    space, and use root plus Full Disk Access when complete coverage matters.
