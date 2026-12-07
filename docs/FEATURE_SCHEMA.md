# Feature schema

Use `sibilla-b schema` to list registered formats. Use `sibilla-b schema --format <format> --stream-mode <mode>` for field definitions and `sibilla-b inspect <base> --columns` for the views published by a run. The [format registry](../crates/sibilla-b-schema/src/mixed.rs) defines the typed measurements.

## Corpus observations

The current corpus contract is `sibilla-base-v3`. Shared measurements include size, byte ratios, Shannon entropy in bits per byte, 4096-byte block entropy, and 256 normalized byte frequencies in byte order. Verified shared measurements can make a partial observation usable. Ambiguous or unresolved files can use the shared view.

| Applicable | Observed | Interpretation |
| --- | --- | --- |
| 0 | 0 | Outside the extraction policy |
| 1 | 0 | Applicable, unavailable |
| 1 | 1 | Measured, including a possible zero |

| Cohort format | Examples of static measurements |
| --- | --- |
| ELF | ELF type, interpreter, stack and writable-executable segment flags, dependency count, executable-section entropy |
| XLS, DOC, PPT | Compound-file streams, macro candidates, embedded-object and encryption markers |
| DOCX | Package inventory and, in decoded mode, external relationship types |
| Shell | Lexical counts for network tools, interpreters, decoding and evaluation tokens |
| PDF | Objects, streams, actions, attachment and URL evidence, and structural co-occurrences |

The schema registry covers additional formats for other input modes. A registry entry can use shared measurements only. Co-occurrences and lexical counts describe visible evidence.

## Office macros and obfuscated files

Decoded mode attempts to decompress VBA source in DOC, XLS, PPT, and DOCX and records lexical indicators. BIFF8 XLS also has independent Excel 4.0/XLM sheet and formula-record counts.

- Presence `1` means evidence was found. Count fields can remain null when analysis is incomplete.
- Presence `0` means a search completed within the supported scope and found no evidence.
- Null covers disabled analysis, unsupported forms, and unavailable evidence.

PPT coverage is limited to exposed compound-file VBA streams. Compiled VBA p-code, arbitrary nested attachments, and non-BIFF8 XLM workbooks are outside the relevant analysis scopes. B unpacks supported encodings and compression statically. Runtime string construction, computed commands, and encrypted payloads can remain opaque. A parse failure alone does not establish obfuscation.

## Standalone PDF tables

Use `sibilla-b inspect <table> --columns` for canonical IDs, roles, and units. See the [PDF measurement definitions](../crates/sibilla-b-schema/src/lib.rs) and [column annotations](../crates/sibilla-b-output/src/registry_annotations.json) for exact semantics.

The standalone schema is `pdf-v5`. It includes `sample_id`, caller-supplied `label`, extraction diagnostics, shared measurements, and PDF columns. CSV represents null with `\N` and escapes leading backslashes in strings. Parquet stores typed nulls.

| Measurement | Scope |
| --- | --- |
| Raw PDF tokens and parsed names | Raw tokens can include strings and comments. Parsed names describe loaded objects. |
| Actions and object graph | Observed trigger contexts, action relationships, reachability, and broken references within the loaded document and traversal limits |
| General stream decoding | Full aggregates require complete coverage. Supported-subset statistics and coverage describe successfully decoded streams. Image-only streams can be skipped. |
| Targeted payloads | Decoded script measurements and attachment signatures use a separate budget. A failed targeted decode leaves aggregate payload measurements null. |
| Image inspection | Metadata in applicable profiles. Optional JPEG decoding reports coverage, successful-subset sizes, and dimension mismatches. |
| History | Historical XRef counts, discarded object IDs, and a legacy document-level JavaScript total remain unavailable. |

Block entropy includes the final short block and uses population standard deviation. The high-entropy stream threshold is strictly above 7.5 bits per byte. PDF action traversal is capped at 64 levels and 100,000 visits.

Disabled and unavailable measurements are null. Review extraction stage, error code, and decode coverage before comparison. The [PDF feature guide](sibilla_pdf_features_explained.md) describes how to interpret the main families.
