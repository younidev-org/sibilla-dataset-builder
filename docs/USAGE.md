# PDF CLI

Use the [corpus workflow](MIXED_FORMATS.md) when processing BFsort exports or multiple formats. These commands produce standalone PDF feature tables.

## Extract PDFs

```sh
sibilla-b extract pdf -i ./samples --type benign -o ./features.parquet
sibilla-b extract pdf -i ./sample.pdf --type unknown -o ./sample.csv
sibilla-b inspect ./features.parquet --json --columns
```

Use a new output path and an explicit label (`benign`, `malicious`, or `unknown`). The output extension selects CSV or Parquet. For an extensionless path, pass `--format csv` or `--format parquet`. Keep the resolved-config sidecar with the table.

| Task | Option |
| --- | --- |
| Limit to the first N sorted paths | `--limit N` |
| Scan only the immediate directory | `--no-recursive` |
| Collect structure without optional decoding | `--stream-mode structural` |
| Attempt bounded JPEG validation in decoded mode | `--decode-images` |
| Save partial, failed, and rejected records | `--failures failures.jsonl` |
| Disable color or progress | `--no-color`, `--quiet` |

PDF table extraction defaults to decoded mode. Compare cohorts with the same profile. See [TOML settings](CONFIGURATION.md) for selection and budgets, and [the dataset protocol](DATASET_PROTOCOL.md#build-from-pdf-tables) for combining labels and building splits.

## Resume an interrupted run

Keep the output's hidden `.OUTPUT.checkpoints/` directory, then repeat the original extraction with `--resume`. Sibilla B verifies the checkpoint settings and the source hashes. A completed output requires a new path for another run.

## Safe demonstration

From the repository root, generate synthetic PDF fixtures and run extraction or a worker comparison.

```sh
cargo run --locked -p sibilla-b-pdf --example generate_fixtures -- .local/demo/samples
sibilla-b extract pdf -i .local/demo/samples --type unknown -o .local/demo/features.parquet
sibilla-b benchmark pdf -i .local/demo/samples --workers 1,2,4
```
