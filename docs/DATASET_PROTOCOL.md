# Dataset protocol

Use `dataset assemble` for a corpus package. Use `dataset build` for standalone PDF extraction tables.

## Publish a frozen split

Prepare JSONL with one row per selected identity. Each row has `sample_id`, `split` (`train`, `validation`, or `test`), and an optional `component_id` for a group of related files.

```sh
sibilla-b dataset assemble --base ./base --assignments ./splits.jsonl -o ./dataset
```

Assembly verifies base checksums, schemas, masks, and joins. Each assignment must refer to a usable labeled observation. Repeated identities and supplied components spanning multiple splits are rejected. Keep the base package, reviewed assignment file, and resulting dataset together. The output contains `splits/{train,validation,test}.parquet` and `dataset_metadata.json`, which records checksums, coverage, and the number of usable labeled identities left unassigned.

For year-based membership, use this alternative.

```sh
sibilla-b dataset assemble --base ./base --validation-year 2024 --test-year 2025 -o ./chronological
```

Training receives years before 2024, validation receives 2024, and test receives 2025 onward. Every usable labeled row needs a year and all three splits need rows. This policy uses the recorded year. Use reviewed frozen assignments for trusted-date rules, unknown-date handling, or component isolation.

## Build from PDF tables

```sh
sibilla-b dataset build -i ./benign.parquet -i ./malicious.csv \
  --split 70:15:15 --seed 42 -o ./pdf-dataset
```

Keep each table's `.OUTPUT.config.json` sidecar. Profiled tables are checked by schema and feature profile across releases. The reviewed 0.5.0 `pdf-v5` legacy profile can be built separately without a sidecar. The build deduplicates by SHA-256 and excludes unknown labels and unavailable extractions. Contradictory known labels fail by default. Use `--conflict-policy quarantine` to exclude those identities.

If all rows have meaningful related-file IDs, add `--group-column collection_id`. Groups stay together, so actual proportions can differ from targets. Review `report.json` and join split membership to `features.parquet` and `manifest.parquet`. [TOML configuration](CONFIGURATION.md#dataset-columns-and-aliases) supports projection and training-only column cleanup.

## Thesis release checks

Sibilla B supplies static observations, outcome accounting, and split materialization. A uniform baseline uses the approved training rows with equal weights. Use the same frozen profile and held-out identities for comparisons.

- Reconcile requests, usable rows, and exclusions. Audit coverage by class, format, source, and trusted period, including unknown dates.
- Review label evidence and related-file isolation before freezing the assignments. Exact hashes only establish exact deduplication.
- Run the E2 diagnostic extraction pilot and the E3 paired policy audit before freezing the full release. Compare missingness and outcome transitions across policies on the same files.
- Keep `sample_id` as a join key and `is_malware` as the target. Exclude scan verdicts, acquisition metadata, and extraction diagnostics from predictors. Fit preprocessing on training rows only.
- Sibilla C or an external curation step can audit groups and attach optional temporal or group-aware weights. Scanner-residual evaluation and model fitting are downstream.
