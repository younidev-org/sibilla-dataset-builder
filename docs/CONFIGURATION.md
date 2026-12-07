# TOML configuration for standalone tables

TOML applies to `extract pdf` and `dataset build`. Use the separate [corpus CLI](MIXED_FORMATS.md) for multi-format extraction and [split assembly](DATASET_PROTOCOL.md#publish-a-frozen-split).

```sh
sibilla-b config init --format pdf -o extract.toml
sibilla-b config init --command dataset -o dataset.toml
sibilla-b config check extract.toml
sibilla-b extract --config extract.toml
sibilla-b dataset build --config dataset.toml
```

Edit paths and labels in the templates before checking or running them. See [PDF extraction TOML](../examples/config/extract-pdf.toml) and [standalone table dataset TOML](../examples/config/dataset.toml).

Each file uses `config_version = 1` and `command = "extract"` or `command = "dataset"`. Explicit CLI flags override TOML, and `-i` replaces configured inputs. TOML paths are relative to the config file, while CLI paths are relative to the working directory. `config check` validates settings without opening samples or creating outputs.

### Extraction option table

| TOML key | Default / allowed values | CLI equivalent | What it controls |
| --- | --- | --- | --- |
| `input.path` | Required file or directory | `-i`, `--input` | Files to extract. |
| `input.format` | `pdf` | `extract pdf` | Select the PDF table extractor. |
| `input.label` | Required: `benign`, `malicious`, `unknown` | `--type` | Assign a label to every input. Unknown samples cannot enter a labeled dataset. |
| `input.limit` | Omitted: no cap; positive integer | `--limit` | Process the first N sorted paths, not a random sample. Discovery still scans the tree. |
| `input.recursive` | `true` | `--recursive` / `--no-recursive` | Include subdirectories. |
| `input.follow_symlinks` | `false` | `--follow-symlinks` / `--no-follow-symlinks` | Allow resolved targets outside the input tree. |
| `output.path` | Required new file | `-o`, `--output` | Write the feature table; existing paths are refused. |
| `output.format` | Infer from `.parquet` or `.csv` | `--format` | Explicitly choose `parquet` or `csv` for extensionless paths. |
| `output.failures` | Omitted: no separate log | `--failures` | JSONL records for partial, failed and rejected inputs. |
| `runtime.workers` | CPU-based; 1–256 | `-j`, `--workers` | Concurrent parser processes; the template chooses 4. |
| `runtime.timeout_seconds` | `30`; positive | `--timeout-seconds` | Per-file wall-clock timeout. |
| `runtime.input_mib` | `64`; positive | `--max-size-mb` | Maximum input file size in MiB. |
| `runtime.resume` | `false` | `--resume` / `--no-resume` | Reuse compatible checkpoints and validate source hashes. |
| `runtime.quiet` | `false` | `--quiet` / `--no-quiet` | Hide progress and status messages. |
| `runtime.color` | `always`; `always`, `auto`, `never` | `--color`; `--no-color` | ANSI colors; `auto` detects terminals, `never` disables colors. |
| `provenance.source` | Omitted | `--source` | Collection source name, stored as metadata. |
| `provenance.collection_id` | Omitted | `--collection-id` | Related-document ID, stored as metadata. |
| `features.common.groups` | All common groups | Config only | Choose `size`, `entropy`, `byte_histogram`; `[]` disables them. |
| `formats.pdf.groups` | All PDF groups below | Config only | Choose which PDF feature families to measure; `[]` disables them. |
| `formats.pdf.stream_mode` | `decoded`; `decoded`, `structural` | `--stream-mode` | Attempt generic stream decoding or collect structural measurements. |
| `formats.pdf.decode_images` | `false` | `--decode-images` / `--no-decode-images` | Attempt bounded JPEG decoding; requires decoded mode and image metadata. |
| `formats.pdf.decoded_mib` | `128`; positive | `--max-decompressed-mb` | Per-stage decoded-data allowance in MiB. |

PDF groups are `structure`, `actions`, `javascript`, `attachments`, `links`, `image_metadata`, and `stream_statistics`. Omit a group list to enable all groups in its namespace. Use `groups = []` to disable those measurements. JavaScript requires actions. JPEG decoding requires decoded mode and image metadata.

## Dataset columns and aliases

Use canonical IDs for exclusions and aliases. `inspect --columns` maps exported columns to names such as `common.entropy_global` and `pdf.*`. Omit the list or use `columns.groups = []` to select all predictive groups. Cleanup uses training rows only. A single distinct non-null training value counts as constant, and all-null columns are handled separately. Inline builds preserve columns by default.

### Dataset option table

| TOML key | Default / allowed values | CLI equivalent | What it controls |
| --- | --- | --- | --- |
| `input.paths` | Required list of feature tables | Repeat `-i`, `--input` | Merge compatible labeled extractions; retain each extraction sidecar. |
| `output.path` | Required new directory | `-o`, `--output` | Destination for the dataset artifacts. |
| `runtime.workers` | CPU-based; 1–256 | `-j`, `--workers` | Writer limit; at most two concurrent writers, not parallel PDF extraction. The template chooses 2. |
| `runtime.quiet` | `false` | `--quiet` / `--no-quiet` | Hide progress/status. |
| `runtime.color` | `always`; `always`, `auto`, `never` | `--color`; `--no-color` | Control ANSI colors. |
| `split.percentages` | `[70, 15, 15]`; total 100 | `--split 70:15:15` | Train, validation and test allocation. Related groups may prevent exact percentages. |
| `split.seed` | `42` | `--seed` | Reproduce the allocation with the same inputs and settings. |
| `split.group_column` | Omitted | `--group-column` | Keep samples sharing a metadata group in one partition. Use meaningful group IDs. |
| `policy.conflict_policy` | `error`; `error`, `quarantine` | `--conflict-policy` | Stop or exclude contradictory labels for identical file hashes. |
| `columns.groups` | `[]`: all predictive groups | Config only | Select registered groups such as `common.entropy` or `pdf.actions`. |
| `columns.exclude` | `[]` | Config only | Remove specific features by canonical ID. |
| `aliases` | No renaming | Config only | Map quoted canonical IDs to exported names. |
| `cleanup.drop_all_null` | `true` in config builds | Config only | Remove features with no measured values in training rows. |
| `cleanup.drop_constant` | `false` | Config only | Remove features with one distinct non-null training value. |

## Reproduce or resume a run

Keep `.OUTPUT.config.json` beside each extraction table and `.OUTPUT.checkpoints/` for an interrupted run. Resume requires the same inputs, labels, selected features, and semantic limits. Worker count can change. Dataset outputs include `resolved_config.json` with the effective settings and projection. See [the dataset protocol](DATASET_PROTOCOL.md#build-from-pdf-tables) for compatibility rules.
