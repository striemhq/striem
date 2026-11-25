//! duckvector: a StrIEM sink that takes OCSF events over the Vector protocol
//! and upserts them into DuckLake over DuckDB's Quack protocol.
//!
//! Each OCSF class has its own table, named after the class
//! (`api_activity`), with the columns of StrIEM's OCSF Parquet schema for it.
//! Events are upserted on `metadata.uid`. An event that does not fit its
//! class's table (no `class_uid`, an unknown class, a field the schema does
//! not have, a value of the wrong type) goes, as JSON, to the `unknown`
//! table's `data` column instead.

pub mod config;
pub mod schema;
mod service;
mod writer;

pub use config::Config;
pub use service::run;

/// Downloads the DuckDB extensions that duckvector loads (quack), so that a
/// container image can carry them and need no network to start.
pub fn install_extensions() -> anyhow::Result<()> {
    duckdb::Connection::open_in_memory()?.execute_batch("INSTALL quack;")?;
    Ok(())
}
