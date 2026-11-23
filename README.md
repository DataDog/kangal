# Kangal

Kangal is a modular macOS forensics tool for incident response and threat hunting. It collects and processes evidence directly on the target host.

## Quick start

Build Kangal:

```bash
make build
```

Collect browser artifacts:

```bash
./kangal collect -m browser
```

Kangal writes one `<timestamp>-<host>-kangal.tar` file. Some sources require root access or Full Disk Access. For more information, see the [documentation](https://scaling-chainsaw-77rmeyw.pages.github.io/).

## Contributing

- Build: `make build`
- Test: `go test ./...`, `golangci-lint run ./...` and `uv run mkdocs build --strict`
- Pull request titles follow [conventional commits](https://www.conventionalcommits.org/), for example `feat: add load test controller` or `fix: correct timeout handling`.
- AI runbooks: [ai-runbooks/README.md](ai-runbooks/README.md)

For more information, see the [contributing guide](docs/CONTRIBUTING.md).
