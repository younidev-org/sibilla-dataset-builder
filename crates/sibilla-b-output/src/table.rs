// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 younidev-org.

//! Scalar Arrow conversion and atomic CSV and Parquet I/O.
use crate::Row;
use anyhow::{Context, Result, bail};
use arrow_array::{
    Array, ArrayRef, BooleanArray, Float64Array, Int64Array, RecordBatch, StringArray,
};
#[cfg(test)]
use arrow_schema::Field;
use arrow_schema::{DataType, Schema};
use parquet::arrow::{ArrowWriter, arrow_reader::ParquetRecordBatchReaderBuilder};
use serde_json::Value;
use std::{fs::File, path::Path, sync::Arc};

/// Convert validated scalar rows into an Arrow record batch.
fn batch(schema: Arc<Schema>, rows: &[Row]) -> Result<RecordBatch> {
    let arrays: Vec<ArrayRef> = schema
        .fields()
        .iter()
        .map(|field| {
            let values: Vec<_> = rows
                .iter()
                .map(|r| r.get(field.name()).unwrap_or(&Value::Null))
                .collect();
            match field.data_type() {
                DataType::Int64 => Arc::new(Int64Array::from(
                    values.iter().map(|v| v.as_i64()).collect::<Vec<_>>(),
                )) as ArrayRef,
                DataType::Float64 => Arc::new(Float64Array::from(
                    values.iter().map(|v| v.as_f64()).collect::<Vec<_>>(),
                )) as ArrayRef,
                DataType::Boolean => Arc::new(BooleanArray::from(
                    values.iter().map(|v| v.as_bool()).collect::<Vec<_>>(),
                )) as ArrayRef,
                _ => Arc::new(StringArray::from(
                    values.iter().map(|v| v.as_str()).collect::<Vec<_>>(),
                )) as ArrayRef,
            }
        })
        .collect();
    Ok(RecordBatch::try_new(schema, arrays)?)
}
/// Reject values incompatible with their declared column types or nullability.
fn validate(schema: &Schema, row: &Row) -> Result<()> {
    for field in schema.fields() {
        let value = row.get(field.name()).unwrap_or(&Value::Null);
        let valid = if value.is_null() {
            field.is_nullable()
        } else {
            match field.data_type() {
                DataType::Int64 => value.as_i64().is_some(),
                DataType::Float64 => value.as_f64().is_some_and(f64::is_finite),
                DataType::Boolean => value.as_bool().is_some(),
                DataType::Utf8 => value.as_str().is_some(),
                _ => false,
            }
        };
        if !valid {
            bail!("invalid value in table column {}", field.name());
        }
    }
    Ok(())
}
/// Atomically publish a new table using its filename extension as the format.
pub fn write(
    path: &Path,
    schema: Arc<Schema>,
    rows: impl IntoIterator<Item = Result<Row>>,
) -> Result<()> {
    let format = path
        .extension()
        .and_then(|s| s.to_str())
        .context("output format required")?;
    write_with_format(path, schema, rows, format)
}
/// Atomically publish a typed table in the explicitly selected format.
pub fn write_with_format(
    path: &Path,
    schema: Arc<Schema>,
    rows: impl IntoIterator<Item = Result<Row>>,
    format: &str,
) -> Result<()> {
    if path.exists() {
        bail!("output already exists");
    }
    let parent = crate::publish::parent(path);
    std::fs::create_dir_all(parent)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    match format {
        "csv" => {
            let mut writer = csv::Writer::from_writer(temporary.as_file_mut());
            writer.write_record(schema.fields().iter().map(|f| f.name()))?;
            for row in rows {
                let row = row?;
                validate(&schema, &row)?;
                writer.write_record(schema.fields().iter().map(|f| match row.get(f.name()) {
                    None | Some(Value::Null) => "\\N".to_owned(),
                    Some(Value::String(s)) => {
                        if s.starts_with('\\') {
                            format!("\\{s}")
                        } else {
                            s.clone()
                        }
                    }
                    Some(v) => v.to_string(),
                }))?;
            }
            writer.flush()?;
        }
        "parquet" => {
            let properties = parquet::file::properties::WriterProperties::builder()
                .set_max_row_group_row_count(Some(4096))
                .build();
            let mut writer =
                ArrowWriter::try_new(temporary.as_file_mut(), schema.clone(), Some(properties))?;
            let mut buffer = Vec::with_capacity(512);
            for row in rows {
                let row = row?;
                validate(&schema, &row)?;
                buffer.push(row);
                if buffer.len() == 512 {
                    writer.write(&batch(schema.clone(), &buffer)?)?;
                    buffer.clear();
                }
            }
            if !buffer.is_empty() {
                writer.write(&batch(schema, &buffer)?)?;
            }
            writer.close()?;
        }
        _ => bail!("output extension must be .csv or .parquet"),
    }
    temporary.as_file().sync_all()?;
    temporary
        .persist_noclobber(path)
        .context("publish output")?;
    File::open(parent)?.sync_all()?;
    Ok(())
}
/// Reject nonfinite numbers before conversion can silently turn them into null.
fn finite(value: f64) -> Result<Value> {
    if !value.is_finite() {
        bail!("nonfinite table number");
    }
    Ok(Value::from(value))
}
/// Stream schema-checked CSV or Parquet rows to the supplied consumer.
pub fn read(
    path: &Path,
    schema: Arc<Schema>,
    mut accept: impl FnMut(Row) -> Result<()>,
) -> Result<()> {
    use std::io::Read;
    let mut magic = [0; 4];
    let count = File::open(path)?.read(&mut magic)?;
    if count < 4 || &magic != b"PAR1" {
        let mut reader = csv::Reader::from_path(path)?;
        let expected: Vec<_> = schema.fields().iter().map(|f| f.name().as_str()).collect();
        if reader.headers()?.iter().collect::<Vec<_>>() != expected {
            bail!("incompatible CSV schema");
        }
        for record in reader.records() {
            let record = record?;
            let mut row = Row::new();
            for (field, value) in schema.fields().iter().zip(record.iter()) {
                let value = if value == "\\N" {
                    Value::Null
                } else {
                    match field.data_type() {
                        DataType::Int64 => Value::from(value.parse::<i64>()?),
                        DataType::Float64 => finite(value.parse::<f64>()?)?,
                        DataType::Boolean => Value::from(value.parse::<bool>()?),
                        _ => Value::from(
                            value
                                .strip_prefix("\\\\")
                                .map(|_| &value[1..])
                                .unwrap_or(value),
                        ),
                    }
                };
                row.insert(field.name().clone(), value);
            }
            accept(row)?;
        }
    } else {
        for row in parquet_rows(path, schema)? {
            accept(row?)?;
        }
    }
    Ok(())
}
/// Stream a typed Parquet table in physical row order.
pub fn parquet_rows(
    path: &Path,
    schema: Arc<Schema>,
) -> Result<impl Iterator<Item = Result<Row>> + use<>> {
    let reader = ParquetRecordBatchReaderBuilder::try_new(File::open(path)?)?;
    if reader.schema() != &schema {
        bail!("incompatible Parquet schema");
    }
    let mut batches = reader.build()?;
    let mut current: Option<(RecordBatch, usize)> = None;
    Ok(std::iter::from_fn(move || {
        loop {
            if let Some((batch, index)) = &mut current
                && *index < batch.num_rows()
            {
                let row = read_batch_row(&schema, batch, *index);
                *index += 1;
                return Some(row);
            }
            current = match batches.next()? {
                Ok(batch) => Some((batch, 0)),
                Err(error) => return Some(Err(error.into())),
            };
        }
    }))
}

/// Decode one Arrow row into scalar values and validate it against its schema.
fn read_batch_row(schema: &Schema, batch: &RecordBatch, index: usize) -> Result<Row> {
    let mut row = Row::new();
    for (field, array) in schema.fields().iter().zip(batch.columns()) {
        let value = if array.is_null(index) {
            Value::Null
        } else {
            match field.data_type() {
                DataType::Int64 => Value::from(
                    array
                        .as_any()
                        .downcast_ref::<Int64Array>()
                        .context("integer column")?
                        .value(index),
                ),
                DataType::Float64 => finite(
                    array
                        .as_any()
                        .downcast_ref::<Float64Array>()
                        .context("float column")?
                        .value(index),
                )?,
                DataType::Boolean => Value::from(
                    array
                        .as_any()
                        .downcast_ref::<BooleanArray>()
                        .context("boolean column")?
                        .value(index),
                ),
                DataType::Utf8 => Value::from(
                    array
                        .as_any()
                        .downcast_ref::<StringArray>()
                        .context("string column")?
                        .value(index),
                ),
                _ => bail!("unsupported table column type"),
            }
        };
        row.insert(field.name().clone(), value);
    }
    validate(schema, &row)?;
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    /// Verify that nonfinite CSV numbers fail rather than becoming missing values.
    #[test]
    fn csv_nonfinite_numbers_are_invalid() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bad.csv");
        let schema = Arc::new(Schema::new(vec![Field::new(
            "value",
            DataType::Float64,
            true,
        )]));
        std::fs::write(&path, "value\nNaN\n").unwrap();
        assert!(read(&path, schema, |_| Ok(())).is_err());
    }
    /// Verify invalid typed values cannot produce a published table.
    #[test]
    fn bad_value_is_not_silently_converted_to_null() {
        let directory = tempfile::tempdir().unwrap();
        let schema = Arc::new(Schema::new(vec![Field::new("size", DataType::Int64, true)]));
        let row = BTreeMap::from([("size".to_owned(), Value::from("bad"))]);
        for extension in ["csv", "parquet"] {
            let path = directory.path().join(format!("bad.{extension}"));
            assert!(write(&path, schema.clone(), vec![Ok(row.clone())]).is_err());
            assert!(!path.exists());
        }
    }
    /// Verify CSV/Parquet equivalence, null/string preservation and overwrite refusal.
    #[test]
    fn csv_parquet_roundtrip_and_no_clobber() {
        let directory = tempfile::tempdir().unwrap();
        let schema = Arc::new(Schema::new(vec![
            Field::new("id", DataType::Utf8, true),
            Field::new("size", DataType::Int64, true),
        ]));
        let rows = vec![
            BTreeMap::from([("id".into(), Value::from("")), ("size".into(), Value::Null)]),
            BTreeMap::from([
                ("id".into(), Value::from("\\N")),
                ("size".into(), Value::from(1)),
            ]),
            BTreeMap::from([
                ("id".into(), Value::from("sample")),
                ("size".into(), Value::from(42)),
            ]),
            BTreeMap::from([
                ("id".into(), Value::from("missing")),
                ("size".into(), Value::Null),
            ]),
        ];
        for extension in ["csv", "parquet"] {
            let path = directory.path().join(format!("features.{extension}"));
            write(&path, schema.clone(), rows.clone().into_iter().map(Ok)).unwrap();
            let mut loaded = Vec::new();
            read(&path, schema.clone(), |row| {
                loaded.push(row);
                Ok(())
            })
            .unwrap();
            assert_eq!(loaded, rows);
            assert!(write(&path, schema.clone(), Vec::<Result<Row>>::new()).is_err());
        }
    }
}
