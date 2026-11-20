# Kangal

Kangal is a modular macOS forensics tool for incident response and threat hunting. It collects and processes evidence directly on the target host.

Modules collect artifacts and live system data. File output uses gzip-compressed JSONL by default. Kangal can also write plain JSONL or stream it over TCP to localhost.

## Quick start

Collect browser artifacts:

```bash
kangal collect -m browser
```

Kangal writes one `<timestamp>-<host>-kangal.tar` file. It holds a timestamped directory with files grouped by module category. Some sources require root access or Full Disk Access.

## Documentation

- [Overview](https://scaling-chainsaw-77rmeyw.pages.github.io/)
- [Architecture](docs/ARCHITECTURE.md)
- [Build and contribute](docs/CONTRIBUTING.md)
