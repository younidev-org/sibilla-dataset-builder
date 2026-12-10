# Corpus extraction

`extract corpus` (alias `extract mixed`) produces one outcome per requested SHA-256 and one feature row per usable observation. Use one of the inputs below. Use a new output directory. Publication is atomic. If extraction is interrupted, rerun the command.

## Extract loose files

```sh
sibilla-b extract corpus --files ./samples --type benign -j 4 -o ./base
sibilla-b inspect ./base --json --columns
```

Files are discovered recursively, symlinks are skipped, and duplicate paths remain in the catalog snapshot. Classification uses content, including recognized shell shebangs. An unreadable or oversized file stops initial hashing. Use a request manifest with expected hashes to capture those cases in the outcome ledger.

## Extract from the Sibilla SQLite inventory

```sh
sibilla-b extract corpus --catalog-sqlite ./sibilla-inventory-2020-2025.sqlite \
  --archive-root ./exports -j 4 -o ./base
```

This input uses `sibilla_b_manifest` in a read-only SQLite inventory with `PRAGMA user_version = 6`. It requires the `sqlite3` CLI with `-safe` support. It selects ELF, XLS, DOCX, shell, PPT, PDF, and DOC.

Under the archive root, keep the relative paths listed in the view, such as `2022-malware-export/pdf.zip`. Sibilla B looks up the exact `export_member_path` inside the ZIP and chooses the extractor from `detected_format`. It checks actual archive and member availability at extraction time, so the legacy `payload_available_locally` field has no effect. Pass `--password-file ./zip-password.txt` for password-protected exports.

Each SHA-256 gets one outcome and at most one feature row. Sibilla B tries indexed copies in year and path order until it verifies the byte size and SHA-256. If every copy fails, the outcome records the first failure. The ledger uses the earliest indexed year when a year is available. The frozen `catalog.jsonl` retains all selected member rows and their provenance.

The inventory's nullable `is_malware` and `clamav_detected` fields supply the class and scanner verdict. The output ledger records the verdict as nullable `is_detected` alongside `clamav_status`. A malware sample ClamAV missed retains `is_malware=true` and `is_detected=false`. Missing scans stay null. Join feature views back to the catalog using `sample_id = sha256`. Sibilla C can balance dates and collections downstream using the catalog metadata.

### Read legacy BFsort export tables

```sh
sibilla-b extract corpus --bfsort-sqlite ./catalog.sqlite \
  --root ./exports --type malicious -j 4 -o ./base
```

The legacy input reads `export_entries` and `occurrences`. It resolves ZIP paths under `<root>/<year>-malware-export/` and uses the caller-supplied label. Add `--additional-requests ./benign.jsonl` for loose files under the same root. These rows need a declared corpus format and a SHA-256 distinct from the archive requests.

### Attach ClamAV results

For inputs other than the Sibilla SQLite inventory, add `--clamav-results ./clamav.jsonl`. Supply one verdict per hash with status `detected`, `no_detection`, `error`, or `unknown`.

```json
{"sample_id":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","status":"no_detection"}
```

All statuses remain eligible for extraction. A malicious file that ClamAV missed has `is_malware=true` and `is_detected=false`. Missing verdicts and scanner errors have `is_detected=null`. BFsort's `detected_format` identifies the file format. Per-file scan verdicts must come from separate evidence. Keep the engine version, signature database, scanner settings, and limits alongside the verdict snapshot for residual evaluation.

## Extract from BFsort objects or a request manifest

```sh
sibilla-b extract corpus --bfsort-query query.json --root ./bfsort-repo \
  --type malicious -o ./base
sibilla-b extract corpus -i requests.jsonl --root ./samples -o ./manifest-base
```

Use a full BFsort query JSON export with occurrence rows. The command freezes it and reads `objects/<first-two-hex>/<sha256>`.

A request manifest is JSONL with one row per `sample_id` and a relative `path` under `--root`. Optional fields are `label` (0, 1, or null), `label_source`, `format_id`, `occurrence_ids`, and `year`. Supply upstream format evidence for files such as shebang-free shell scripts. Catalog and local evidence can produce an ambiguous route; usable shared features can still be published.

## Choose an extraction profile

| Option | Default | Effect |
| --- | --- | --- |
| `--stream-mode` | `structural` | Use `decoded` for bounded PDF stream and payload, OOXML relationship, and Office macro measurements |
| `--decode-images` | Off | Enable bounded PDF JPEG inspection in decoded mode |
| `--max-size-mb` | 64 | Input limit in MiB |
| `--max-decompressed-mb` | 128 | Decoded-byte limit in MiB per supported stage; Office macro analysis also has an 8 MiB ceiling |
| `--timeout-seconds` | 30 | Per-file wall timeout |
| `-j` | CPU-based | Parallel parser processes |

```sh
sibilla-b schema
sibilla-b schema --format xls --stream-mode decoded
```

See the [feature schema](FEATURE_SCHEMA.md) for [Office macro coverage and obfuscated files](FEATURE_SCHEMA.md#office-macros-and-obfuscated-files). Use one observation profile across comparable cohorts.

## Read the base package

| Artifact | Contents |
| --- | --- |
| `features/<view>.parquet` | `sample_id` and typed measurements |
| `masks/<view>.parquet` | Applicability and observation bits in metadata column order, excluding `sample_id` |
| `outcomes.parquet` | All requested identities, labels, route evidence, extraction outcomes, and scan status |
| `catalog.json` or `catalog.jsonl` | Frozen input snapshot or SQLite projection |
| `clamav.jsonl`, `additional-requests.jsonl` | Optional input snapshots |
| `base_metadata.json`, `report.json` | Contract, schemas, observation profile, checksums, and coverage |

`inspect` validates the package and reconciles outcomes, features, and masks. Join tables by `sample_id`. Continue with [frozen splits](DATASET_PROTOCOL.md#publish-a-frozen-split).
