# Corpus extraction and frozen splits

Sibilla B produces one outcome per requested SHA-256 and one feature row per usable observation. The registry follows Appendix A of the Sibilla thesis. Dedicated adapters have explicit feature schemas. Registered formats without a dedicated adapter use the shared byte measurements.

## Extract loose files

Run `extract corpus` on a single file or a directory. It recursively scans regular files, skips symlinks, hashes each input, and extracts each unique SHA-256 once. Supply the class for the whole input with `--type benign`, `--type malicious`, or `--type unknown`. For per-file labels, shebang-free shell scripts, or year metadata, use a request manifest with catalog format evidence.

```sh
sibilla-b extract corpus --files ./samples --type benign -j 4 -o ./sibilla-base
sibilla-b inspect ./sibilla-base --json --columns
```

Loose inputs must be readable and fit within `--max-size-mb` so they can be assigned a verified identity. A failure during hashing stops the run and identifies the affected path. Use a request manifest when expected hashes are available and missing or oversized samples need outcome rows. After hashing, workers verify the bytes again to detect changes. The loose-file snapshot records each original relative path, including duplicate content.

A supported shell shebang supplies local format evidence. Extensionless files and renamed files use the same content routing. Use the BFsort SQLite input below to read the individual members of sorted export ZIPs.

`extract mixed` is an alias for `extract corpus`. Corpus outputs are staged and published atomically. An interrupted corpus run can be restarted with the same command.

## Extract the 2020–2025 BFsort ZIP corpus

Put the annual BFsort export directories under one root. Sibilla B resolves each catalog row using `<root>/<year>-malware-export/<archive_path>` and reads the member named in `export_entries.path`. The SQLite mode requires the `sqlite3` CLI with `-safe` support.

```sh
sibilla-b extract corpus --bfsort-sqlite ./20-25-malware.sqlite \
  --root ./exports --type malicious -j 4 -o ./sibilla-base
```

This input mode selects ELF, XLS, DOCX, shell, PPT, PDF, and DOC by the catalog's detected format. The 2020–2025 snapshot has 245,552 unique hashes after this selection. Members are read in memory, checked against catalog size and SHA-256, and sent to the corresponding static extractor. The outcome ledger records unavailable archives, unreadable members, and rejected samples. If your BFsort exports are password-protected, pass `--password-file ./zip-password.txt` with the authorized password.

Add `--additional-requests ./benign.jsonl` to include benign files under the same root. Each line supplies `sample_id`, relative `path`, `label` set to 0, a supported `format_id`, and a `year` if using chronological splits. A hash appearing in both inputs is rejected. SQLite entries with the same hash are extracted once from the earliest catalog year, and the projected catalog snapshot preserves the selected rows and their provenance.

### Attach ClamAV results

Pass `--clamav-results ./clamav.jsonl` with one record per SHA-256 for the scanner run you want to evaluate. Use `detected`, `no_detection`, `error`, or `unknown` as the `status`.

```json
{"sample_id":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","status":"no_detection"}
```

The SQLite `detected_format` column is BFsort's file format. The catalog and year-by-format charts cannot identify which individual hashes ClamAV flagged. Supply per-file scan records to attach those verdicts. Hashes without a matching record have `clamav_status=unknown` and `is_detected=null`. Errors also have a null detection flag. All four scanner statuses are eligible for extraction.

`is_malware` records the class supplied by the source. A malicious sample with a completed scan and no detection has `is_malware=true` and `is_detected=false`. Join features and split metadata by `sample_id`. Use `is_malware` as the training target and use the ClamAV fields for baseline evaluation and evaluation of the unflagged subset.

## Extract from BFsort

Freeze the catalog query and point Sibilla B at the repository containing its objects.

```sh
bfsort --json query ./2021-malware-ingested --include-format elf,xls,docx,shell,ppt,pdf,doc > query.json
sibilla-b extract corpus --bfsort-query query.json --root ./2021-malware-ingested \
  --type malicious -j 4 -o ./sibilla-2021-base
```

Use the full query output with occurrence rows. Each stored object is read from `objects/<first-two-hex>/<sha256>`. The copied snapshot preserves every occurrence, source record, detector decision, and original name in the query. The outcome table reports unique identities and occurrence counts separately. Payloads must already be readable under the repository's access policy.

For per-file labels or files from multiple collections, use a JSONL request manifest and a common root. Each line contains `sample_id` and a path relative to `--root`. Optional fields are `label` (0, 1, or null), `label_source`, `format_id`, and `occurrence_ids`. A format ID refers to upstream identification evidence. Paths must stay inside the root and may use neutral names.

```json
{"sample_id":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","path":"benign/empty.sample","label":0,"label_source":"benign-catalog","occurrence_ids":["benign-001"]}
```

```sh
sibilla-b extract corpus -i requests.jsonl --root ./samples -j 4 -o ./sibilla-base
sibilla-b schema
sibilla-b schema --format elf
sibilla-b schema --format docx --stream-mode decoded
```

Input bytes must match the expected SHA-256 before extraction. Local signatures and catalog decisions can produce an ambiguous route. A generic ZIP or CFB signature can coexist with a more specific catalog classification. A format inferred solely from a filename suffix has no role in routing. A malformed file can still contribute shared observations. Unreadable and oversized files, identity mismatches, and worker failures retain outcome rows.

The default mixed policy is structural. `--stream-mode decoded` enables optional PDF stream/payload measurements and bounded decoding of OOXML relationship parts. `--decode-images` adds the existing PDF JPEG stage in decoded mode. Stored ZIP members and CFB streams are measured from directory metadata. PNG and JPEG image routes read headers. These adapters operate on bytes within the same supervised worker infrastructure as PDF extraction.

| Dedicated views | Library | Measurements |
| --- | --- | --- |
| PDF | lopdf and the existing PDF adapter | `pdf-static-v6` adds trigger indicators, observable co-occurrences, and an unreachable-object ratio to the PDF structure measurements |
| ELF | object | `elf-v2` adds CPU/ELF type, interpreter and dynamic segment flags, executable stack and writable-executable segment indicators, dependency count, symbol table presence, and maximum executable-section entropy |
| PE, Mach-O | object | Bitness, sections, segments, symbols, and import/export counts. Universal Mach-O reports architecture count and a partial outcome. |
| DOCX | zip and quick-xml | `docx-macros-v3` counts external hyperlinks, templates, OLE objects, images, and other external relationships separately in decoded mode |
| XLSX, PPTX | zip and quick-xml | Package entries, declared sizes, macro and embedded part names, relationship part counts, and optional external relationship counts |
| DOC, XLS, PPT | cfb | `office-cfb-macros-v3` adds VBA module candidates, VBA directory streams, and named native, packaged, and link stream markers to the compound-file inventory |
| CFB, MSI | cfb | Stream and storage inventory, declared sizes, and VBA, embedded-object, and encrypted-package markers |
| ZIP, JAR, APK | zip | Entry, directory, encryption, and declared size aggregates |
| Shell | encoding_rs and shlex | `shell-static-v2` adds lexical counts for network tools, shell launchers, decoders, evaluation, permission changes, and URL tokens |
| JavaScript, PowerShell, Python, batch | encoding_rs | UTF-8 or BOM-marked UTF-16 text measurements for catalog-routed scripts |
| PNG, JPEG | png and jpeg-decoder | Image header dimensions, components, and available bit depth |
| Other and unresolved formats | infer and shared byte extractor | Shared size, byte ratios, histogram, and entropy |

PDF co-occurrence indicators describe evidence in the same document. They do not establish a connection between the events. Executable attachment type indicators require decoded mode. An ELF without a GNU stack declaration has an unknown executable-stack value. VBA container markers count candidate stream names. Decoded mode adds the source and workbook measurements described below. Shell counts describe words, including potential arguments, with unknown values when lexing fails.

The extraction schemas use the `sibilla-base-v3` contract. Detector `sibilla-content-v2` adds shell shebang recognition. Earlier base packages remain readable by `inspect` and `dataset assemble`. Use a consistent detector and extraction policy across cohorts you intend to compare.

## Office macro coverage and encoded content

In decoded mode, DOC, XLS, PPT, and DOCX can expose VBA projects. The extractor reads identified VBA directory records and decompresses the referenced module source. It reports the number of decoded modules and lexical counts of auto-entry names, launch-related names, and HTTP(S) prefixes. Token counts can include comments, literals, and declarations. The XLS adapter also reads BIFF8 workbook records to count declared Excel 4.0 macro sheets and their formula records. VBA and XLM presence are independent observations.

| Result | Meaning |
| --- | --- |
| Presence `1` | The extractor observed project or macro-sheet evidence in the supported scope |
| Presence `0` | The applicable search completed and found no such evidence within that scope |
| Presence null | Structural profile, unsupported representation, failed read, or insufficient evidence |
| Count null with presence `1` | The project was identified but its source measurements could not be completed |

Macro work has an 8 MiB ceiling per analysis and respects smaller configured budgets. Collector limits, malformed or encrypted content, and unsupported records can yield partial observations. PowerPoint coverage is limited to exposed VBA compound-file streams. VBA inside PowerPoint records, compiled VBA p-code, and macros inside arbitrary nested attachments require separate analysis. Older non-BIFF8 XLS workbooks have unknown XLM availability.

### Obfuscated files

Sibilla B decodes supported storage encodings and compression formats. For example, decoded PDF mode can unpack supported streams and decoded Office mode can decompress VBA text. It extracts evidence visible in those bytes and preserves the file's structural measurements when deeper reading fails.

Sibilla B treats code and formulas as data. Runtime string construction, computed command names, encrypted payloads, and VBA or XLM behavior that requires execution can remain invisible to static token counts. Shell measurements are lexical. An observed zero is meaningful only for the field's stated scope, and a parsing failure does not establish obfuscation or benignness. Keep partial and unavailable counts visible when auditing a dataset.

## Read the base package

| Path | Content |
| --- | --- |
| `features/<view>.parquet` | `sample_id` and the typed predictive columns for that view |
| `masks/<view>.parquet` | `sample_id`, `applicable`, and `observed` |
| `outcomes.parquet` | All requested identities, labels, route evidence, identity verification, status, and failure reasons |
| `catalog.json` or `catalog.jsonl` | Input snapshot or the frozen projection of the SQLite export catalog |
| `clamav.jsonl`, `additional-requests.jsonl` | Optional snapshots of verdicts and loose-file requests |
| `base_metadata.json` | Registry, schemas, column order and units, extraction policy, and artifact checksums |
| `report.json` | Requested, usable, and outcome counts with per-format coverage and labels |

Use `inspect` on the base directory to validate checksums, reconcile the feature and outcome tables, and show counts by view. Use `--json` for the coverage report and `--columns` for the feature schema.

Join by `sample_id`. Remove the join key when fitting a model. Use the per-view column order from `base_metadata.json` to interpret the two strings of `0` and `1` in `masks/`. The strings exclude `sample_id`.

| Applicable | Observed | Meaning |
| --- | --- | --- |
| 0 | 0 | Outside the declared view or extraction policy |
| 1 | 0 | Applicable measurement is unavailable |
| 1 | 1 | Observed value, including numeric zero |

The usability rule for this version retains an outcome with verified shared byte measurements. `common` is the view for formats without a dedicated profile and unresolved format evidence. Dedicated views also contain the shared columns. `--stream-mode`, size limits, and the exact schema identify the observation policy. Keep the snapshot and metadata with the tables.

## Publish a frozen split

Supply one JSONL row per selected identity with `sample_id`, `split` (`train`, `validation`, or `test`), and optional `component_id`.

```sh
sibilla-b dataset assemble --base ./sibilla-base --assignments splits.jsonl -o ./frozen-dataset
```

The command verifies artifact hashes, schemas, masks, and all feature-to-outcome joins. An assignment must refer to a usable labeled observation. Duplicate assignments and components spanning multiple splits fail validation. The output contains split membership Parquet tables and metadata linking the validated base and assignment snapshot by checksum. The report records how many usable labeled identities were left unassigned. Retain the base package alongside the splits.

### Derive chronological splits

For the 2020–2025 corpus, this example uses years before 2024 for training, 2024 for validation, and 2025 onward for testing.

```sh
sibilla-b dataset assemble --base ./sibilla-base \
  --validation-year 2024 --test-year 2025 -o ./frozen-dataset
```

Chronological assembly assigns every usable labeled sample with a year and requires three nonempty splits. To enforce isolation for known malware families or other related groups, supply frozen assignments with `component_id` instead. Check each split's coverage by format, class, and ClamAV status in `dataset_metadata.json`. The split tables carry `is_malware`, `clamav_status`, `is_detected`, and year alongside the join key for the feature views.
