# Quick start

These examples show how to collect evidence with Kangal.

- Collect browser artifacts into one archive file:

```bash
kangal collect -m browser
# Creates: 20251113-143022-host1-kangal.tar
# Contains: 20251113-143022-host1-kangal/browser/*.json.gz
```

- Collect specific modules and keep the directory instead of the archive:

```bash
kangal collect -m safari_history,safari_downloads --no-archive
# Creates: 20251113-143022-host1-kangal/browser/safari-history.json.gz
#          20251113-143022-host1-kangal/browser/safari-downloads.json.gz
```

!!! warning "The `all` group includes the filesystem timeline"
    Some examples on this page use `-m all`. This group includes
    `filesystem_timeline`, which can produce millions of records and tens of
    GB of output. Use an output target with enough free space. See
    [modules with large output](modules-and-groups.md#modules-with-large-output).

- Divide the archive into parts of 500 MiB for upload:

```bash
kangal collect -m all --split-size 500M
# Creates: 20251113-143022-host1-kangal.tar.001, 20251113-143022-host1-kangal.tar.002, ...
```

- Upload the archive to a presigned S3 PUT URL, then delete the local file:

```bash
export KANGAL_S3_PUT_URL="$PUT_URL"
sudo -E kangal collect -m all --s3-upload
```

- Upload one gzip-compressed JSONL file that a log pipeline can ingest:

```bash
export KANGAL_S3_PUT_URL="$PUT_URL"
sudo -E kangal collect -m all --out records.json.gz --s3-upload
```

!!! warning "Use `sudo -E` for S3 uploads"
    Kangal reads the upload URL only from `KANGAL_S3_PUT_URL`. `sudo` removes
    environment variables. Without `-E`, `sudo kangal ... --s3-upload` stops
    with an error before the collection starts. Do not put the URL on the
    `sudo` command line (`sudo KANGAL_S3_PUT_URL=... kangal`), because process
    listings and EDR tools record command lines.

- Collect to one gzip-compressed file:

```bash
kangal collect -m safari_history --out output.json.gz
```

File output is gzip-compressed by default. Use a `.json.gz` extension so that
other tools can identify the content. For plain JSONL, use `--no-compression`:

```bash
kangal collect -m safari_history --no-compression --out output.json
```

- Stream results as JSONL over TCP, for ingestion or testing:

```bash
kangal collect -m npm_packages --tcp 9000
```

- Show results as formatted JSON in the terminal:

```bash
kangal show npm_packages
```

- Correlate a collection with an external case or orchestration run:

```bash
kangal collect -m browser --collection-id incident-2026-08-06
```

`--collection-id` accepts any non-empty string. Kangal keeps the value
verbatim in records and logs. If the flag is not set or is empty, Kangal
generates a UUID v4. If you set the value, you are responsible for its
uniqueness.

## Concurrency

By default, `collect` runs up to 8 modules at the same time. To set a
different positive limit, use `--concurrency N`. For no limit, use
`--concurrency 0`. Some modules must start together because they share a live source.
If a positive limit is smaller than such a group, Kangal stops before the
collection starts. For the scheduling model, see
[runtime scheduling and concurrency](../ARCHITECTURE.md#runtime-scheduling-and-concurrency).

```bash
kangal collect -m all --concurrency 4
```
