# Releases

Download the standalone `sibilla-b` executable or the archive from [GitHub Releases](https://github.com/younidev-org/sibilla-dataset-builder/releases). The archive bundles the executable, [quick start](RELEASE_README.md), and license. Packages currently target Linux x86-64 GNU.

Download `SHA256SUMS` and verify the checksum for the downloaded asset. For the standalone binary, run `chmod +x sibilla-b`, then `./sibilla-b --help`. For other supported Linux targets, [build from source](../README.md#development).

## Maintainer reference

The [release workflow](../.github/workflows/release.yml) runs on a `v*` tag pointing to `main` HEAD. The tag must match the workspace version, with a `v` prefix. Formatting, Clippy, tests, and an optimized build gate packaging. The workflow verifies asset checksums and creates a GitHub release draft for review and publication.
