# Collection manifest

The CLI tries to write two metadata records: a started record and a final record.
These records describe the requested work and the known results. They do not prove
that Kangal delivered every evidence record.

Kangal tries to write and flush the started record before modules run.
Collection can continue if either fails. Errors during setup can prevent both manifests.

After the modules stop and Kangal writes their last records, Kangal tries to
write the final record. This write has its own time limit, and a cancelled
command does not stop it. Output errors or that time limit can prevent the
final record. Final-write and writer-close errors occur too late to change the
prepared final status or its error list. The same is true for a debug log
write error: Kangal reports it when the run ends. During the run, a flush
error on the debug log file can still make the run partial.

Record counts include the module records that Kangal wrote to the output without an error. They do not
include manifests or `kangal_debug` records. Buffered data or a later flush failure can prevent delivery
of counted records.

An unresolved module name is not a failed module, because it never started.
Kangal stops before collection when a name in `-m` is not a module or a
group. Thus, only a group member that is not a registered module can be
unresolved.

A started record without its final record does not prove completion.
Individual evidence records can be useful, but they do not prove full delivery.
See the [collection command](https://github.com/DataDog/kangal/blob/main/internal/cli/collect.go) for manifest fields and status selection.
