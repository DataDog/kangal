# Permissions

Some modules (for example Safari databases and TCC-protected locations)
need Full Disk Access. Give Full Disk Access to the app that starts Kangal
(the terminal app, or the EDR agent). `sudo` alone does not give Full Disk
Access. When macOS stops a read, the module writes the failure to its
`collection_status` record. See [Status record](../output/status-record.md).
