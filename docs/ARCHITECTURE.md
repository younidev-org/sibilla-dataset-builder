# Architecture

| Crate | Responsibility |
| --- | --- |
| `sibilla-b-cli` | Input catalogs, commands, worker scheduling, and presentation |
| `sibilla-b-core` | Worker protocol, supervision, resource limits, and process restrictions |
| `sibilla-b-common-features` | Shared byte statistics |
| `sibilla-b-formats` | Content routing and library-backed adapters |
| `sibilla-b-pdf` | Static PDF measurements |
| `sibilla-b-schema` | Format registry and versioned observations |
| `sibilla-b-output` | Table schemas, CSV/Parquet I/O, and atomic publication |
| `sibilla-b-dataset` | Package validation, deduplication, and splits |

The CLI freezes the input catalog and keys requests by SHA-256. Workers verify the bytes before measurement and receive extraction limits independently of labels and splits. ZIP requests are ordered by archive so workers can reuse parsed directories. The package writer streams the ledger, features, and masks using bounded queues and disk spools. Inspection and split assembly both reconcile the published checksums, ledger, and feature views.

Standalone PDF extraction uses per-record checkpoints, then writes rows in hash order with input order as a tie-breaker. Checkpoint verification and loose-file corpus discovery share the same bounded input hashing. Both dataset workflows stream split rows into Parquet. Input paths and identity maps remain in memory. Measured durations may vary across runs.

See [security limits](../SECURITY.md) for process isolation and [development commands](../README.md#development) for builds and tests.
