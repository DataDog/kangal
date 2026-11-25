# Permissions

Some modules (for example Safari databases and TCC-protected locations)
need Full Disk Access. Give Full Disk Access to the app that starts Kangal
(the terminal app, or the EDR agent). `sudo` alone does not give Full Disk
Access. When macOS stops a read, the module writes the failure to its
`collection_status` record. See [Status record](../output/status-record.md).

macOS does not let root with Full Disk Access read data vaults and some other
paths. Some modules record these paths with the rules in
[Paths that macOS protects](../output/status-record.md#paths-that-macos-protects).
These paths do not make the run partial.
