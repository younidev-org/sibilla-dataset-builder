<a href="https://github.com/younidev-org/sibilla-dataset-builder"><img src="docs/assets/sibilla-dataset-builder-banner.svg" alt="Sibilla Dataset Builder" width="100%"></a>

<div align="center">

  <p align="center">
    <a href="https://www.kernel.org/"><img src="https://img.shields.io/badge/Linux-5.6%2B-FCC624?style=for-the-badge&amp;logo=linux&amp;logoColor=black" alt="Platform: Linux 5.6 or newer"></a>
    <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Rust-1.88%2B-000000?style=for-the-badge&amp;logo=rust&amp;logoColor=white" alt="Rust: 1.88 or newer"></a>
    <a href="https://github.com/younidev-org/sibilla-dataset-builder/releases"><img src="https://img.shields.io/badge/Release-View_Releases-2EA44F?style=for-the-badge" alt="View project releases"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--or--later-2EA44F?style=for-the-badge" alt="License: GPL-3.0-or-later"></a>
    <a href="docs/README.md"><img src="https://img.shields.io/badge/Documentation%20Hub-0969DA?style=for-the-badge&amp;logo=mdbook&amp;logoColor=white" alt="Open the Sibilla Dataset Builder documentation hub"></a>
  </p>

  <p>A Rust CLI for static feature extraction and reproducible multi-format datasets.</p>

  <p align="center">
    <a href="#features">Features</a> •
    <a href="#quick-start">Quick Start</a> •
    <a href="#development">Development</a> •
    <a href="#guides">Guides</a>
  </p>
</div>

---

## Features

- Extract static features for ELF, XLS, XLSX, DOCX, shell, PPT, PDF, and DOC using content and catalog evidence.
- Read loose files, JSONL manifests, BFsort objects, and cataloged ZIP members.
- Publish SHA-256 keyed Parquet views, observation masks, and an outcome ledger with labels, provenance, and optional ClamAV results.
- Assemble reproducible train, validation, and test memberships using frozen assignments or catalog years.
- Inspect package integrity, extraction outcomes, and feature schemas from the CLI.

> [!CAUTION]
> Use a dedicated VM or container for untrusted files. Sibilla B reads files statically. See [security limits](SECURITY.md).

## Quick start

Use `sibilla-b` on Linux 5.6+ (x86-64 or AArch64). See [releases](docs/RELEASES.md) for packaged binaries or [Development](#development) to build from source. For a local release build, use `target/release/sibilla-b`.

### Extract a corpus

Use a single file or directory with one caller-supplied class. Set `--type` to `benign`, `malicious`, or `unknown`.

```sh
sibilla-b extract corpus --files ./samples --type benign -j 4 -o ./base
sibilla-b inspect ./base --json
```

For sorted BFsort ZIP exports, use the Sibilla SQLite inventory to locate and verify each member. Labels and ClamAV verdicts come from the inventory.

```sh
sibilla-b extract corpus --catalog-sqlite ./sibilla-inventory-2020-2025.sqlite \
  --archive-root ./exports -j 4 -o ./malware-base
```

Corpus extraction defaults to structural measurements. Use `--stream-mode decoded` to enable supported decoded measurements under configured limits. See the [corpus guide](docs/MIXED_FORMATS.md) for per-format coverage, ZIP passwords, per-file labels, and ClamAV verdicts.

### Hand off to Sibilla C

Pass the complete base directory to Sibilla C for offline dataset auditing and split assignment. The package contains format-specific feature Parquet files, observation masks, `outcomes.parquet`, and the frozen manifest. Consult the SQLite catalog for occurrence dates and collection records. Join on `sample_id` in Parquet and `sha256` in SQLite.

Freeze the split before computing training weights. Keep the unweighted training set as a baseline for any temporal weighting experiment. Use explicit assignments when the corpus pairs dated malware with undated benign reference files.

### Assemble a dataset

To publish reviewed split memberships with Sibilla B, supply one assignment per selected SHA-256 in `splits.jsonl`, with `sample_id` and `split`. The output contains validated split memberships that join to the base feature views by `sample_id`.

```sh
sibilla-b dataset assemble --base ./base --assignments ./splits.jsonl -o ./dataset
```

For a dated catalog, use `--validation-year` and `--test-year` to derive chronological splits. See the [dataset protocol](docs/DATASET_PROTOCOL.md#publish-a-frozen-split) for assignment validation and output artifacts.

## Development

Building from source requires Rust 1.88+ and Cargo. Run commands from the repository root.

| Need | Command |
| --- | --- |
| Build the CLI | `cargo build --release --locked` |
| Install the test runner | `cargo install cargo-nextest --locked` |
| Run tests | `cargo nextest run --workspace --all-targets --locked` |
| Check formatting | `cargo fmt --all --check` |
| Run Clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| Try two formats with local sample files | [Corpus demonstration](docs/USAGE.md#try-a-two-format-corpus) |

## Guides

Browse the [documentation hub](docs/README.md) or start with a task below.

| I want to… | Start here |
| --- | --- |
| Find commands for extraction, inspection, and assembly | [CLI usage](docs/USAGE.md) |
| Extract a corpus from loose files or BFsort exports | [Corpus extraction](docs/MIXED_FORMATS.md) |
| Assemble and audit dataset splits | [Build a dataset](docs/DATASET_PROTOCOL.md) |
| Understand missing values and output columns | [Feature schema](docs/FEATURE_SCHEMA.md) |
| Handle untrusted files safely | [Security](SECURITY.md) |
| Use a packaged executable | [Releases](docs/RELEASES.md) |

## Tech stack

<p align="left">
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Rust-1.88%2B-000000?style=for-the-badge&amp;logo=rust&amp;logoColor=white" alt="Rust 1.88 or newer"></a>
  <a href="https://www.kernel.org/"><img src="https://img.shields.io/badge/Linux-5.6%2B-FCC624?style=for-the-badge&amp;logo=linux&amp;logoColor=black" alt="Linux 5.6 or newer"></a>
  <a href="https://docs.rs/clap/4.6.7/clap/"><img src="https://img.shields.io/badge/clap-4.6.7-4479A1?style=for-the-badge" alt="clap 4.6.7 CLI argument parsing"></a>
  <a href="https://arrow.apache.org/"><img src="https://img.shields.io/badge/Apache_Arrow-60.1.0-D22128?style=for-the-badge" alt="Apache Arrow 60.1.0 typed tables"></a>
  <a href="https://parquet.apache.org/"><img src="https://img.shields.io/badge/Apache_Parquet-60.1.0-D22128?style=for-the-badge" alt="Apache Parquet 60.1.0 table storage"></a>
  <a href="https://docs.rs/indicatif/0.18.6/indicatif/"><img src="https://img.shields.io/badge/indicatif-0.18.6-4479A1?style=for-the-badge" alt="indicatif 0.18.6 terminal progress"></a>
  <a href="https://nexte.st/"><img src="https://img.shields.io/badge/cargo_nextest-Test_runner-4479A1?style=for-the-badge" alt="cargo nextest test runner"></a>
</p>

---

## License

Distributed under the [GNU General Public License v3.0 or later](LICENSE).
