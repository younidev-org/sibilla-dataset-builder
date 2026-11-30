// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

//! Versioned feature tables and atomic publication.
pub mod mixed;
mod pdf;
pub mod publish;
pub mod quality;
pub mod registry;
mod table;

pub use pdf::{extraction_schema, row, row_selected};
pub use table::{parquet_rows, read, write, write_with_format};

/// One scalar record keyed by its output column names.
pub type Row = std::collections::BTreeMap<String, serde_json::Value>;
