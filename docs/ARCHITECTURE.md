# Architecture reference

[< Back to Sibilla Dataset Builder](../README.md) • [Documentation Hub](README.md)

Contributor reference. For commands, see [CLI usage](USAGE.md) or [mixed-format extraction](MIXED_FORMATS.md).

## Crate responsibilities

| Crate | Responsibility |
| --- | --- |
| `sibilla-b-cli` | Commands, presentation, user labels |
| `sibilla-b-core` | Worker processes, restrictions, supervision, JSON protocol |
| `sibilla-b-common-features` | Shared byte statistics |
| `sibilla-b-pdf` | Static PDF parsing from bytes and limits |
| `sibilla-b-formats` | Content routing and library-backed format adapters |
| `sibilla-b-schema` | Versioned typed records, format registry, and measurement declarations |
| `sibilla-b-output` | Typed CSV/Arrow/Parquet tables and atomic publication |
| `sibilla-b-dataset` | Table validation, deduplication, grouped and frozen splits |

The mixed CLI keeps catalog loading, worker scheduling, and artifact publication in separate modules. The PDF crate separates raw extraction and format orchestration from parsed-document measurements. The output crate owns Arrow feature schemas, row conversion, table I/O, and publication. The PDF extractor and output schema share the same declared PDF name vocabulary.

## Processing and storage

- Deterministic discovery feeds N coordinator threads.
- Each thread supervises one reusable parser process.
- Results pass through a bounded channel into per-record disk checkpoints.
- Records are ordered by hash, with input-order tie-breaks.
- Parquet batches contain at most 512 rows.
- Full feature rows spool to disk; paths and identity/group maps remain in RAM.
- External manifests and sorting are still needed for million-file scale.

The mixed pipeline reads hash-keyed requests, checks content identity in workers, and writes a sorted outcome ledger. A bounded result queue per worker and disk spools feed per-format features and masks. Package metadata includes the input snapshot and extraction policy fingerprints. Frozen split assembly validates the package and joins by SHA-256 without rereading input samples.

## Boundaries

| Boundary | Rule |
| --- | --- |
| Extractor inputs | Bytes and limits; no label or split information |
| Sample opening | Linux `openat2` with `RESOLVE_NO_SYMLINKS`; reject nonregular files |
| Explicit symlink following | Resolve targets during discovery |
| Worker logs | Suppress stderr; return fixed failure codes |
| Isolation | Filesystem/kernel isolation remains incomplete |
| Output | Synchronize and publish without overwriting existing paths |
| Determinism | Feature values and ordering stable; observed durations vary |

Keep new format parsers in independent crates. Do not couple parsing to orchestration or dataset logic. Future incompatible schemas must not be silently merged.
