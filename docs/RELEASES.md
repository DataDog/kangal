# Release Process

## Automated Releases

Kangal uses GitHub Actions to build and publish a release automatically each time someone pushes code to the `main` branch.

### How It Works

1. **Trigger**: a push to the `main` branch, except a push with only documentation changes.
2. **Build**: the workflow creates one universal macOS binary for both architectures:
    - macOS Intel (amd64)
    - macOS Apple Silicon (arm64)
3. **Version**: the first 6 characters of the git commit hash, for example `12961d`. GitHub shows the same prefix for the commit.
4. **Release**: the workflow creates a GitHub release with `kangal-darwin-universal.tar.gz`.

### Release Naming

The release tag has the format `v{githash}`.

Example: `v12961d`

### Workflow Configuration

The workflow file is `.github/workflows/release.yml`. The workflow:

- Runs only on the `main` branch
- Skips a run when only documentation files change
- Uses the macOS runner to build native binaries
- Uses `lipo` to combine the architectures into one universal binary

The archive contains the binary, `LICENSE`, `NOTICE`, `LICENSE-3rdparty.csv`,
and `THIRD_PARTY_LICENSES.txt`.
Keep these files together when you distribute a release.

When you update dependencies or bundled documentation assets, update the
component list, attribution overrides, and the corresponding license texts.

The preserved BSD-4-Clause notices also require this statement in advertising
that mentions the features or use of the covered software:

> This product includes software developed by the University of California,
> Berkeley and its contributors.

### Manual build (if needed)

Use macOS with the Xcode command line tools for this build. To prepare a release, use the workflow above.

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
