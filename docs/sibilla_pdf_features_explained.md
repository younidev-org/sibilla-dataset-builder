# Interpreting PDF features

[Feature schema](FEATURE_SCHEMA.md#standalone-pdf-tables) defines scopes and missing values. Use `inspect --columns` to map the examples below to the exact table columns.

| Family | What a measurement can tell you | Common ambiguity |
| --- | --- | --- |
| Byte histogram and entropy | How varied the bytes are globally and across 4096-byte blocks | Compression, encryption, and legitimate images can all raise entropy |
| Objects, references, and raw tokens | Whether certain structures or names appear in the bytes or loaded document | A raw token can occur in text. A loaded object can be unreachable. |
| Actions | Which trigger contexts, such as document-open or annotation, reference an observed action | Reader behavior and required user interaction vary |
| Attachments and URI actions | Presence of embedded content, declared links, decoded signatures, or literal IP hosts | Attachments and links are common in benign documents |
| Filters and stream sizes | How stream bytes are encoded and how much decoding was possible | Filter chains and missing results can reflect ordinary compression or parser limits |
| Images | Declared image properties and optional JPEG decoding results | An unsupported codec and an invalid JPEG are different outcomes |

Inspect the corresponding coverage fields before comparing counts. A zero is an observed absence within the measured scope. Null means the measurement is unavailable or inapplicable. See [PDF investigation examples](sibilla_pdf_critical_features.md) for reading multiple signals together.
