# Sibilla B quick start

Run from the extracted archive directory on Linux x86-64 GNU. The corpus workflow covers ELF, XLS, DOCX, shell, PPT, PDF, and DOC.

```sh
./sibilla-b --help
./sibilla-b extract corpus --files ./samples --type benign -o ./base
./sibilla-b inspect ./base --json
./sibilla-b dataset assemble --base ./base --assignments ./splits.jsonl -o ./dataset
```

Use the class that applies to your input (`benign`, `malicious`, or `unknown`). Each split assignment needs a `sample_id` and a `split` of `train`, `validation`, or `test`. Use new output paths.

For sorted BFsort ZIPs, use `./sibilla-b extract corpus --catalog-sqlite ./sibilla-inventory-2020-2025.sqlite --archive-root ./exports -o ./archive-base`. This input mode requires the `sqlite3` CLI with `-safe` support.

Use a dedicated VM or container for untrusted samples. Sibilla B extracts static measurements and records unavailable measurements as null.

See the [full documentation](https://github.com/younidev-org/sibilla-dataset-builder/tree/main/docs) and [security limits](https://github.com/younidev-org/sibilla-dataset-builder/blob/main/SECURITY.md). License terms are in the bundled `LICENSE`.
