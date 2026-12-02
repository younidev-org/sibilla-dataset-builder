# PDF investigation examples

| Signals seen together | What to check |
| --- | --- |
| Document-open action and reachable JavaScript | Check the trigger context and whether the script payload could be decoded. Lexical indicators describe visible text. |
| Action-linked attachment and executable signature | Verify the link between the action and file specification. A leading-byte match is evidence of a possible file type. |
| External references and scripting | Use typed URI and action relationships to distinguish explicit action evidence from unrelated strings. |
| High entropy, unusual filters, or parser errors | Review stream coverage, encryption, and decoder limits before interpreting the measurements. |

These observations help prioritize static review. Feature usefulness for classification needs held-out evaluation with the same extraction profile. See [feature definitions](FEATURE_SCHEMA.md) and [release checks](DATASET_PROTOCOL.md#thesis-release-checks).
