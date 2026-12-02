# Sibilla B quick start

Run from the extracted archive directory on Linux x86-64 GNU.

```sh
./sibilla-b --help
./sibilla-b extract corpus --files ./samples --type benign -o ./base
./sibilla-b inspect ./base --json
./sibilla-b dataset assemble --base ./base --assignments ./splits.jsonl -o ./dataset
```

Use the class that applies to your input (`benign`, `malicious`, or `unknown`). Each split assignment needs a `sample_id` and a `split` of `train`, `validation`, or `test`. Use new output paths.

For standalone PDF tables, run `./sibilla-b extract pdf -i ./samples --type benign -o ./features.parquet`. Keep the resolved-config sidecar with the table.

Use a dedicated VM or container for untrusted samples. Sibilla B extracts static measurements and preserves unavailable values as null.

See the [full documentation](https://github.com/younidev-org/sibilla-dataset-builder/tree/main/docs) and [security limits](https://github.com/younidev-org/sibilla-dataset-builder/blob/main/SECURITY.md). License terms are in the bundled `LICENSE`.
