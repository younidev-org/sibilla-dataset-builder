<a href="https://github.com/younidev-org/sibilla-dataset-builder"><img src="docs/assets/sibilla-dataset-builder-banner.svg" alt="Sibilla Dataset Builder" width="100%"></a>

<div align="center">

  <p align="center">
    <a href="https://www.kernel.org/"><img src="https://img.shields.io/badge/Linux-5.6%2B-FCC624?style=for-the-badge&amp;logo=linux&amp;logoColor=black" alt="Platform: Linux 5.6 or newer"></a>
    <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Rust-1.88%2B-000000?style=for-the-badge&amp;logo=rust&amp;logoColor=white" alt="Rust: 1.88 or newer"></a>
    <a href="https://github.com/younidev-org/sibilla-dataset-builder/releases"><img src="https://img.shields.io/badge/Release-View_Releases-2EA44F?style=for-the-badge" alt="View project releases"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--or--later-2EA44F?style=for-the-badge" alt="License: GPL-3.0-or-later"></a>
    <a href="docs/README.md"><img src="https://img.shields.io/badge/Documentation%20Hub-0969DA?style=for-the-badge&amp;logo=mdbook&amp;logoColor=white" alt="Open the Sibilla Dataset Builder documentation hub"></a>
  </p>

  <p>A Rust CLI for extracting static file features and assembling reproducible datasets.</p>

  <p align="center">
    <a href="#features">Features</a> •
    <a href="#showcase">Showcase</a> •
    <a href="#quick-start">Quick Start</a> •
    <a href="#development">Development</a> •
    <a href="#guides">Guides</a>
  </p>
</div>

---

## Features

- 🔎 Extract static PDF features or build mixed-format Parquet packages from BFsort catalogs.
- 📊 Save features as CSV or Parquet, with explicit nulls for unavailable values.
- ♻️ Resume interrupted runs without repeating validated records.
- 🧬 Combine labeled tables, remove exact duplicates, and create train/validation/test splits.
- 🎛️ Use progress bars, optional colors, short flags, or quiet output for scripts.
- 🧪 Try generated safe PDFs or measure throughput on your own corpus.

```mermaid
flowchart LR
    PDFs[PDF files] --> Tables[CSV or Parquet features]
    Tables --> Dataset[Dataset]
    Dataset --> Splits[Train / validation / test]
```

> [!CAUTION]
> Use a dedicated VM/container for untrusted files. The tool never executes or renders PDFs, but its worker restrictions are not complete isolation.

<details>
<summary><strong>Before using the results</strong></summary>

- `pdf-v5` is still in development; unsupported measurements remain null.
- Temporal evaluation and million-file external sorting are not available.
- Related files need meaningful grouping to avoid leakage between splits.
- Peak memory and storage type are not measured automatically by benchmarks.
- Parser-internal decompression is limited per stream and by worker memory; it does not have a complete aggregate accounting limit.

See [feature meanings](docs/FEATURE_SCHEMA.md), [dataset rules](docs/DATASET_PROTOCOL.md), and [security limits](SECURITY.md).

</details>

## Showcase

See [safe demonstration](docs/USAGE.md#safe-demonstration) generates three one-page PDFs and builds a grouped dataset from them.

## Quick start

Use `sibilla-b` on Linux 5.6+ (x86-64 or AArch64). See [releases](docs/RELEASES.md) for packaged binaries or [Development](#development) to build from source.

If you built locally, replace `sibilla-b` below with `target/release/sibilla-b`.

For BFsort snapshots, mixed-format views, and frozen split assignments, follow [mixed-format extraction](docs/MIXED_FORMATS.md).

### 1. Configure PDF extraction

```sh
sibilla-b config init --format pdf -o extract.toml
sibilla-b config check extract.toml
sibilla-b extract --config extract.toml
```

Edit the generated paths and set `input.label` to benign, malicious, or unknown before running. Paths in TOML resolve beside the config. Inputs are read-only and output paths must be new. See [configuration](docs/CONFIGURATION.md) for feature groups and overrides.

### 2. Build a dataset

```sh
sibilla-b config init --command dataset -o dataset.toml
sibilla-b dataset build --config dataset.toml
```

Edit `input.paths` in the dataset config to combine labeled tables. Check the resulting `report.json`; use meaningful related-file grouping when available. Inline commands such as `sibilla-b extract pdf -i samples --type benign -o features.parquet` remain supported.

### 3. Inspect the result

```sh
sibilla-b inspect ./features.parquet
sibilla-b inspect ./features.parquet --columns
sibilla-b inspect ./features.parquet --json
```

Inspection reads every row, reporting labels, statuses, error reasons, missing values, decoding coverage statuses, unsupported filter names, and up to five sample errors. `--columns` maps readable names to canonical IDs and exported names.

### 4. Adjust a run

| I want to… | Add this option |
| --- | --- |
| Collect structure without optional decoding | `--stream-mode structural` |
| Process at most 10,000 files | `--limit 10000` on `extract pdf` |
| Use four workers | `-j 4` on `extract pdf` |
| Resume an interrupted extraction | `--resume`, keeping the original input and output arguments |
| Turn colors off | `--no-color` or `--color never` |
| Hide progress and status | `--quiet` |
| Inspect actions, JavaScript and attachment indicators | Default `--stream-mode decoded`; [feature definitions](docs/FEATURE_SCHEMA.md#static-malware-related-measurements-pdf-v5) |
| Save failed or partial records | `--failures failures.jsonl` |
| Read command help | `--help` |

Start with the [safe demonstration](docs/USAGE.md#safe-demonstration) if you have no PDFs ready. The private `.fixtures` corpus is not required.

## Development

Building from source requires Rust 1.88+ and Cargo. Run commands from the repository root.

| Need | Command |
| --- | --- |
| Build the CLI | `cargo build --release --locked` |
| Install the test runner | `cargo install cargo-nextest --locked` |
| Run tests | `cargo nextest run --workspace --all-targets --locked` |
| Check formatting | `cargo fmt --all --check` |
| Run Clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| Generate safe fixtures | `cargo run -p sibilla-b-pdf --example generate_fixtures -- .local/demo/samples` |

## Guides

Choose a guide by task, or browse the complete [documentation hub](docs/README.md):

| I want to… | Start here |
| --- | --- |
| Extract PDFs, resume, or try sample commands | [CLI usage](docs/USAGE.md) |
| Extract multiple formats from a BFsort snapshot | [Mixed-format extraction](docs/MIXED_FORMATS.md) |
| Combine tables and create reliable splits | [Build a dataset](docs/DATASET_PROTOCOL.md) |
| Understand missing values and output columns | [Read the feature table](docs/FEATURE_SCHEMA.md) |
| Handle untrusted PDFs safely | [Security](SECURITY.md) |
| Use a packaged executable | [Releases](docs/RELEASES.md) |

## Tech stack

<p align="left">
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Rust-1.88%2B-000000?style=for-the-badge&amp;logo=rust&amp;logoColor=white" alt="Rust 1.88 or newer"></a>
  <a href="https://www.kernel.org/"><img src="https://img.shields.io/badge/Linux-5.6%2B-FCC624?style=for-the-badge&amp;logo=linux&amp;logoColor=black" alt="Linux 5.6 or newer"></a>
  <a href="https://docs.rs/clap/4.6.7/clap/"><img src="https://img.shields.io/badge/clap-4.6.7-4479A1?style=for-the-badge" alt="clap 4.6.7 CLI argument parsing"></a>
  <a href="https://docs.rs/lopdf/0.46.0/lopdf/"><img src="https://img.shields.io/badge/lopdf-0.46.0-4479A1?style=for-the-badge" alt="lopdf 0.46.0 static PDF parsing"></a>
  <a href="https://arrow.apache.org/"><img src="https://img.shields.io/badge/Apache_Arrow-60.1.0-D22128?style=for-the-badge" alt="Apache Arrow 60.1.0 typed tables"></a>
  <a href="https://parquet.apache.org/"><img src="https://img.shields.io/badge/Apache_Parquet-60.1.0-D22128?style=for-the-badge" alt="Apache Parquet 60.1.0 table storage"></a>
  <a href="https://docs.rs/indicatif/0.18.6/indicatif/"><img src="https://img.shields.io/badge/indicatif-0.18.6-4479A1?style=for-the-badge" alt="indicatif 0.18.6 terminal progress"></a>
  <a href="https://nexte.st/"><img src="https://img.shields.io/badge/cargo_nextest-Test_runner-4479A1?style=for-the-badge" alt="cargo nextest test runner"></a>
</p>

---

## License

Distributed under the [GNU General Public License v3.0 or later](LICENSE).
