# Output

## Output destinations

Before transport encoding, records are always line-delimited JSON (JSONL).
File output is gzip-compressed by default. These flags select the destination:

- no destination flag (default): gzip-compressed `.json.gz` files in a timestamped directory, with one subdirectory for each module category. At the end of the run, Kangal packs the directory into one uncompressed `<timestamp>-<host>-kangal.tar` file.
- `--out <path>`: one gzip-compressed JSONL file
- `--no-compression`: plain `.json` files in default mode, or plain JSONL with `--out`
- `--no-archive`: keep the timestamped directory instead of the `.tar` file
- `--split-size <size>`: divide the `.tar` file into parts of this size, for example `500M` or `2G` (default mode only)
- `--s3-upload`: upload the `.tar` file, or the `--out` file, to the presigned S3 PUT URL in `KANGAL_S3_PUT_URL`, then delete the local file. The maximum size is 5 GiB. Not with `--tcp`, `--no-archive` or `--split-size`. Kangal takes the URL only from the environment, so the URL is not in the process list. Use `sudo -E`.
- `--keep-local`: keep the local file after the upload
- `--tcp <port>`: plain JSONL over a single TCP connection to localhost (no TLS yet)

`--tcp` takes precedence over `--out`. Compression options do not affect TCP.
With `--tcp`, Kangal connects before the run and stops if no receiver
listens. If the receiver stops reading for 30 seconds, Kangal stops sending.
Kangal then reports the minimum number of records that it did not send, and exits with status 1.

To extract split parts, run `cat <timestamp>-<host>-kangal.tar.* | tar -x`.

Kangal deletes the local file only when S3 confirms that it stored the same bytes.

A run that succeeds prints nothing. With `-v`, Kangal logs one Debug line
for each output file or directory when the run ends. For an uploaded file,
this line gives the SHA-1 and the upload result. With `--tcp`, or with
`--out` and no `--s3-upload`, Kangal logs no such line. Kangal logs these
lines after it closes the output, so the debug log does not contain them.

| Result | Debug line |
|---|---|
| Archive | `output: <timestamp>-<host>-kangal.tar` |
| Split archive | One line for each part: `output: <timestamp>-<host>-kangal.tar.001`, `output: <timestamp>-<host>-kangal.tar.002`, and so on |
| Directory (`--no-archive`, or Kangal kept it after an error) | `output: <timestamp>-<host>-kangal` |
| Failed or skipped upload (Kangal also prints the error) | `output: <file>` |
| S3 confirmed the bytes | `uploaded: <file> (sha1 <sha1>, verified; local file deleted)` |
| S3 confirmed the bytes, with `--keep-local` | `uploaded: <file> (sha1 <sha1>, verified; local file kept)` |
| S3 confirmed the bytes, but Kangal could not delete the file (Kangal also prints the error) | `uploaded: <file> (sha1 <sha1>, verified; local file not deleted: <reason>)` |
| S3 accepted the file but sent no checksum | `upload not verified; local file kept: <file> (sha1 <sha1>; S3 returned no CRC-64/NVME checksum)` |
| S3 accepted the file but sent a different checksum | `upload not verified; local file kept: <file> (sha1 <sha1>; S3 returned CRC-64/NVME "<remote>", Kangal computed <local>)` |

An upload that S3 accepted but did not confirm does not change the exit code.
A failed upload or a failed delete makes Kangal exit with status 1.
Without `-v`, Kangal prints log lines only for errors. While the
`--progress` display runs, Kangal prints no log lines outside the display
(see [Progress display](#progress-display)).

When Kangal cannot write records, for example because the disk is full,
it prints the first failure for each module and error in full. At the end,
it prints one line for each module and error with the number of the other
failures: `write failed for <N> more records of <module>: <error>`. With
`-v`, each failure also shows at debug level. The `errors` list in the
final manifest has one entry for each module and error: the first error,
followed by `(and <N> more records of <module>)` when the same failure
occurred again.

### Checks before collection

Before it collects, Kangal stops for these problems. It prints the error,
exits with status 1, and writes no output.

- `KANGAL_S3_PUT_URL` is set, but `--s3-upload` is not given. Add
  `--s3-upload`, or unset the variable.

### Progress display

`--progress` (`-p`) shows the run details and the live state of each
module on stderr. The display works only when stderr is a terminal. It does
not change the records, stdout or the exit code.

The header depends on the terminal:

- When the terminal can draw images, the header also shows the Kangal logo.
- When the terminal cannot draw images and is wide enough, the header shows
  the Kangal name in large text characters.
- When the terminal is not wide enough, or its width is not known, the
  header shows only the run details.

`NO_COLOR` turns off the colour and the logo image. The text logo stays.

- Each row shows a symbol: `○` pending, `◐` running (the circle turns),
  `✓` done, `!` partial and `✗` failed. A module is partial when its
  `collection_status` record has `partial: true`. That record gives the
  reasons. See [Status record](../output/status-record.md).
- A shared source row shows its live count of entries or lines. A module
  row shows the number of records that Kangal wrote for it.
- While the display runs, Kangal prints no log lines on stderr outside the
  display. Kangal keeps the lines at error level and above, and prints them
  below the summary so that they are not lost. The heading
  `Errors during collection:` comes above them. When Kangal kept no line,
  it prints no heading. The debug log keeps the lines from before the
  output closes. With `-v`, the last log lines show in the display, above
  the bar, when the terminal is tall enough.
- At the end, a summary gives the counts, each partial or failed module,
  the number of modules that did not finish and the upload result. The
  error lines from the display time and a command error print below the
  summary.
- For each partial module, the summary lists the causes, with up to 3 paths
  for each cause and a fix hint. The display finds each cause from the
  error text in the status record. See
  [Status record](../output/status-record.md).

| Cause | How Kangal finds it | Fix |
|---|---|---|
| Privacy | The error text has `operation not permitted`. | Give Full Disk Access to the app that starts Kangal (the terminal app, or the EDR agent). |
| Root | The error text has `permission denied`. | Run Kangal with `sudo`. When Kangal runs as root, the summary gives no fix. |
| Other | All other reasons. | Read the `collection_status` record. |

### Debug log

`collect` writes its log lines to its output, with or without `-v`. The debug
log does not contain the lines that Kangal logs while or after it closes the
output. Each line becomes one record with module `kangal_debug` and category
`collection_meta`. When the message starts with `<name>: `,
`data.log_source` holds that name: the module, or the package of a helper
that several modules share. To get the lines of one module, filter on
`data.log_source`, for example `cron_jobs`.

The `level` and `message` of the line are top-level fields of the record.
They are not in `data`. The record `data` holds all other fields of the line.
A level or message that is empty or not a string stays in `data`. Log tools
such as Datadog read the top-level `level` and `message` as the status and
message of the event. To get all lines of the debug log, filter on
`module:kangal_debug`. To get the lines of one level, filter on the status,
for example `status:debug` or `status:error`.

`event_time` is the time of the line, and `event_time_desc` is `log_time`.
When a line has no time that Kangal can read, `event_time` is the `collected`
time of the record. Its `event_time_desc` is then
`collection_time (log line has no parseable time field)`.
A line that is not valid JSON keeps its text in `data.raw` and the parser
error in `data.parse_error`. This record has no top-level `level` or
`message`.

- Default mode: the file `collection_meta/kangal-debug.json.gz` in the
  timestamped directory (`kangal-debug.json` with `--no-compression`). It is
  in the `.tar` file or its parts, and in the upload with `--s3-upload`. With
  `--no-archive`, it stays in the directory.
- `--out`: the same file as the other records.
- `--tcp`: the same connection as the other records.

`-v` also prints each line on stderr as readable text. If Kangal cannot write
a debug log record, it stops the debug log. At the end of the run, it reports
the error and the minimum number of lines that it got and did not write.
Lines from earlier writes that were still in a buffer can also be lost, and
the last record before the error can be incomplete. Kangal then exits with status 1.

Kangal code must not log artifact content. Log lines can still
contain the paths that Kangal opened, account names, command invocations and
error text. Some module log lines also contain values from artifacts, such as
symlink targets or key names.

Kangal keeps each collected JSON event at or below 920 KiB, including its newline.
See [large output records](#large-output-records) for chunk fields and reassembly steps.

## Output strategies

File output is streaming gzip by default. `--no-compression` selects plain
JSONL. `--out` selects one file for all records. Without `--out` or `--tcp`,
Kangal makes a timestamped directory with category subdirectories and files
for each module.

TCP uses plain JSONL. Kangal sends TCP records in batches, so it can keep a
record in a buffer for up to 200 ms before it sends the record. Kangal must
send each batch in 30 seconds or less. If it cannot, Kangal sends no more
records on the connection.

The directory name is `YYYYMMDD-HHMMSS-<host>-kangal`: the UTC start time and
a file-safe form of the hostname (lowercase, no `.local`, other characters
changed to `-`, at most 63 characters). Two hostnames can give the same
`<host>`, so the `hostname` field of each record keeps the exact value.

In the default mode, Kangal packs the directory into one uncompressed tar
archive at the end of the run. Then it deletes the directory. `--split-size`
cuts the tar stream into parts of a fixed byte size. `--no-archive` keeps the
directory.

Kangal makes the archive only when all module files closed without an error.
If the archive step fails, Kangal keeps the directory and removes the
incomplete archive files. Kangal makes the archive after it writes the final
manifest. Thus the archive contains the final manifest, but the manifest
cannot record an archive failure.

Kangal does not handle signals, so Ctrl+C or a killed process stops Kangal
before the archive step. The directory stays, and incomplete archive files can
stay next to it.

Each run reserves a new directory. If the timestamped name, or its archive,
already exists, Kangal adds a numeric suffix (`-2`, `-3`, ...). The maximum
number of split parts is 999, so `cat <dir>.tar.*` joins them in the correct
order. See
[output destinations](#output-destinations) for usage.

With `--s3-upload`, Kangal uploads the archive, or the `--out` file, at the
end of the run, with up to three attempts. Unless `--keep-local` is set,
Kangal deletes the local file only when the CRC-64/NVME checksum that S3
returns matches the file. If the upload fails, the file stays and Kangal exits
with an error. The upload runs after the final manifest and after the debug
log closes, so the output does not record the upload result. With `-v`, stderr
shows the result line. With `--progress`, the summary shows it. Stderr always
shows an upload error.

At startup, Kangal removes `KANGAL_S3_PUT_URL` from its environment, so the
commands that it runs do not inherit the URL.

Manifests use their own file in multi-file mode. Single-file and TCP output
put manifests and module records in one stream.

In multi-file mode, the debug log records have their own file,
`collection_meta/kangal-debug.json.gz` (`kangal-debug.json` with
`--no-compression`). Kangal closes the debug log before the other output. In
one stream, debug log records can come before the started manifest and after
the final manifest.

If the process stops, gzip readers can still read the completed parts of each
module file. Kangal does not force module files to storage, so a system crash
can lose data. Before Kangal deletes the source directory, it forces each
archive file and the directory that contains them to storage. For the writer
model, see [output writer](../ARCHITECTURE.md#output-writer).

### Large output records

The output writers keep each JSON line, with its newline, at or below 920 KiB.
This limit applies to collected records in TCP, plain files and gzip files.
For gzip files, the limit applies before compression.
Small records keep their existing format.

A larger record becomes one `evidence_manifest` event and linked
`evidence_chunk` events. Each chunk holds at most 192 KiB of the input JSON
bytes before base64 encoding. The chunks keep the full record, including its
header and all source fields. This output step does not parse or discard
source fields. Debug log records use the same output path, so a large one
also becomes chunks.

These fields appear in `data`:

| Field | Meaning |
|---|---|
| `record_kind` | `evidence_manifest` for the summary, or `evidence_chunk` for a part of the record. |
| `evidence_chunked` | `true` on the summary and each chunk. |
| `evidence_id` | Unique ID for this record and its chunks. |
| `record_encoding` | `json;base64`. Decode each chunk from base64 before joining its bytes. |
| `record_sha1` | SHA-1 of the input JSON record, without a newline. |
| `record_original_length` | Byte count of that JSON record, without a newline. |
| `record_chunk_count` | Number of chunks needed to build the record. |
| `record_chunk_index` | Zero-based index, present on chunks only. |
| `record_base64` | Base64 bytes for this chunk, present on chunks only. |
| `header_truncated` | `true` when Kangal decreased a repeated header string, for example a long debug log `message`, to a preview of at most 4 KiB. The chunks keep the full header. |

To build a record from its chunks:

1. Group the chunks by `evidence_id`.
2. Make sure that every index from zero to `record_chunk_count - 1` is present once.
3. Decode each `record_base64` value and join the bytes in index order.
4. Compare the joined byte count and SHA-1 with `record_original_length` and `record_sha1`.
5. Parse the joined bytes as JSON.

A failed write or cancellation can leave an incomplete chunk group.
Do not treat that group as a full record. Kangal returns the output error.
The Agent receives separate events. It does not join the chunks automatically.
Downstream searches must build large records from their chunks before they can use the fields of that record.
Module record counts include only source records. They do not include these transport events.

Source: [`jsonwriter.go`](https://github.com/DataDog/kangal/blob/main/internal/output/jsonwriter.go)
and [`tcpwriter.go`](https://github.com/DataDog/kangal/blob/main/internal/output/tcpwriter.go).
