# CLI usage

Use a corpus package to extract, inspect, and assemble features for ELF, XLS, DOCX, shell, PPT, PDF, and DOC.

| Task | Command |
| --- | --- |
| Extract from a file or directory | `sibilla-b extract corpus --files ./samples --type benign -o ./base` |
| Extract from sorted BFsort ZIPs | `sibilla-b extract corpus --catalog-sqlite ./sibilla-inventory-2020-2025.sqlite --archive-root ./exports -o ./base` |
| Inspect coverage, outcomes, and columns | `sibilla-b inspect ./base --json --columns` |
| View the format registry or one schema | `sibilla-b schema` or `sibilla-b schema --format elf` |
| Publish split memberships | `sibilla-b dataset assemble --base ./base --assignments ./splits.jsonl -o ./dataset` |

See the [corpus guide](MIXED_FORMATS.md) for input layouts, extraction limits, and scanner verdicts. The [dataset protocol](DATASET_PROTOCOL.md#publish-a-frozen-split) covers assignment files and chronological splits.

## Try a two-format corpus

Run this on the supported Linux host with `sibilla-b` on your PATH. It reads a small shell fixture and the system's ELF `true` binary as data.

```sh
demo=$(mktemp -d)
mkdir "$demo/samples"
printf '#!/bin/sh\nprintf "hello\\n"\n' > "$demo/samples/example-script"
cp /bin/true "$demo/samples/example-binary"
sibilla-b extract corpus --files "$demo/samples" --type benign -o "$demo/base"
sibilla-b inspect "$demo/base" --json
```

Look for the `shell` and `elf` feature views in the report.

## Standalone PDF tables

Use this workflow for CSV output, PDF-specific feature selection, checkpoint resume, and PDF throughput benchmarks.

### Extract PDFs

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

### Resume an interrupted run

Keep the output's hidden `.OUTPUT.checkpoints/` directory, then repeat the original extraction with `--resume`. Sibilla B verifies the checkpoint settings and the source hashes. A completed output requires a new path for another run.

### Benchmark PDF extraction

From the repository root, generate synthetic PDF fixtures and run extraction or a worker comparison.

```sh
cargo run --locked -p sibilla-b-pdf --example generate_fixtures -- .local/demo/samples
sibilla-b extract pdf -i .local/demo/samples --type unknown -o .local/demo/features.parquet
sibilla-b benchmark pdf -i .local/demo/samples --workers 1,2,4
```
