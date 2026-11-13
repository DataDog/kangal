# Release Process

## Automated Releases

Kangal uses GitHub Actions to automatically build and publish releases whenever code is pushed to the `main` branch.

### How It Works

1. **Trigger**: Pushes to the `main` branch (excluding documentation-only changes)
2. **Build**: Creates a universal macOS binary supporting both architectures:
    - macOS Intel (amd64)
    - macOS Apple Silicon (arm64)
3. **Version**: Uses the first 6 characters of the git commit hash (e.g., `12961d`), the same prefix that GitHub shows for the commit
4. **Release**: Automatically creates a GitHub release with `kangal-darwin-universal.tar.gz`

### Release Naming

Releases are tagged with the format: `v{githash}`

Example: `v12961d`

### Workflow Configuration

The workflow is defined in `.github/workflows/release.yml` and:

- Only runs on the `main` branch
- Skips runs when only documentation files are changed
- Uses the macOS runner to build native binaries
- Combines architectures using `lipo` for universal binary support

The archive contains the binary, `LICENSE`, `NOTICE`, `LICENSE-3rdparty.csv`,
and `THIRD_PARTY_LICENSES.txt`.
Keep these files together when you distribute a release.

When you update dependencies or bundled documentation assets, update the
component list, attribution overrides, and the corresponding license texts.

The preserved
BSD-4-Clause notices also require this statement in advertising that mentions
the covered software's features or use:

> This product includes software developed by the University of California,
> Berkeley and its contributors.

### Manual build (if needed)

Use macOS with the Xcode command line tools for this build. Use the workflow above to prepare a release.

```bash
# Get the current version
GITHASH=$(git rev-parse --short=6 HEAD)

# Build for both architectures
CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build -ldflags "-X github.com/DataDog/kangal/internal/types.Version=${GITHASH}" -o kangal-darwin-amd64 ./cmd/kangal
CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -ldflags "-X github.com/DataDog/kangal/internal/types.Version=${GITHASH}" -o kangal-darwin-arm64 ./cmd/kangal

# Create universal binary
lipo -create -output kangal-darwin-universal kangal-darwin-amd64 kangal-darwin-arm64

# Verify
lipo -info kangal-darwin-universal
./kangal-darwin-universal version
```
