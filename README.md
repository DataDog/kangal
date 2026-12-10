# Kangal

[![made-with-Go](https://img.shields.io/badge/Made%20with-Go-1f425f.svg)](http://golang.org) 

<p align="center">
  <img src="./docs/kangal-with-text.png" alt="Kangal" width="300" />
</p>

Kangal is a modular macOS forensics tool for incident response and threat hunting. It collects and processes evidence directly on the target host. For more information, refer to the [announcement blog post](https://securitylabs.datadoghq.com/articles/kangal-open-source-macos-forensics/) and the [official documentation](https://datadog.github.io/kangal/).

## Quick start

You can install Kangal from GitHub releases, or using go install:

```shell
# Install through GitHub releases
curl -fL -o kangal-darwin-universal.tar.gz https://github.com/DataDog/kangal/releases/latest/download/kangal-darwin-universal.tar.gz
tar -xzf kangal-darwin-universal.tar.gz ./kangal-darwin-universal
mkdir -p "$HOME/.local/bin"
mv kangal-darwin-universal "$HOME/.local/bin/kangal" && xattr -d com.apple.quarantine "$HOME/.local/bin/kangal"
export PATH="$HOME/.local/bin:$PATH"
kangal --help

# Install through go install
go install -v github.com/datadog/kangal/cmd/kangal@latest
```

You can then execute Kangal:

```
kangal list
kangal list chrome
kangal collect --modules chrome,vscode_extensions,launch_items --no-archive
```

Sample output:

```
20261210-161244-HOSTNAME-kangal
├── apps
│   └── vscode-extensions.json.gz
├── browser
│   ├── chrome-cookies.json.gz
│   ├── chrome-downloads.json.gz
│   ├── chrome-extensions.json.gz
│   ├── chrome-history.json.gz
│   └── chrome-notifications.json.gz
├── collection_meta
│   ├── kangal-debug.json.gz
│   └── kangal.json.gz
└── system
    └── launch-items.json.gz
```

Some sources require root access or Full Disk Access. For more information, see the [documentation](https://datadog.github.io/kangal/).

## Development

Build Kangal locally:

```bash
make build
```

## Contributing

- Build: `make build`
- Test: `go test ./...`, `golangci-lint run ./...` and `uv run mkdocs build --strict`
- Pull request titles follow [conventional commits](https://www.conventionalcommits.org/), for example `feat: add load test controller` or `fix: correct timeout handling`.
- AI runbooks: [ai-runbooks/README.md](ai-runbooks/README.md)

For more information, see the [contributing guide](docs/CONTRIBUTING.md).

## Acknowledgements

Although the commit history does not show it, these people were crucial, core contributors to Kangal:

- Aurelien Denis ([@adn-ddg](https://github.com/adn-ddg)): many modules, and the optimization of the Kangal AI runbooks.
- Anton Kalinin: the research for the FSEvents and filesystem timeline modules.
- Christina Berardi ([@cberardi4](https://github.com/cberardi4)): early support for the project, help to define its direction, internal adoption, and many module contributions.

## Disclaimers

This product includes software developed by the University of California, Berkeley and its contributors.