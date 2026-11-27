//! Runtime configuration for duckvector.

use std::net::SocketAddr;
use std::path::PathBuf;

/// The full service configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// The address that the Vector input gRPC server binds to.
    pub input: SocketAddr,
    /// The Quack server, as DuckDB's `quack:` URL (`quack:ducklake:9494`).
    pub server: String,
    /// The Quack server's auth token. Local test servers may run without one.
    pub token: Option<String>,
    /// How to check the server's TLS certificate. (Quack uses TLS for every
    /// host but localhost.)
    pub tls: Tls,
    /// The DuckLake catalog's name on the server (`ATTACH 'ducklake:…' AS
    /// <catalog>` there).
    pub catalog: String,
    /// The schema in that catalog that holds the tables.
    pub schema: String,
    /// The OCSF Parquet schema directory (the one with the category
    /// subdirectories), which defines each class's table.
    pub schemas: PathBuf,
}

/// How duckvector checks the Quack server's certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Tls {
    /// The system's trusted CAs: for a server with a CA-signed certificate.
    #[default]
    System,
    /// Pin this SHA-256 certificate fingerprint (hex, colons optional): for a
    /// self-signed certificate, such as the one the ducklake server makes.
    Fingerprint(String),
    /// Pin the fingerprint of the certificate in this PEM file. It is read on
    /// each connection attempt, so it may appear after duckvector starts.
    CertFile(PathBuf),
    /// Plain HTTP, for a server started with TLS off.
    Disabled,
}

impl Config {
    /// Returns the quoted `<catalog>.<schema>.<table>` name of `table`.
    pub fn table(&self, table: &str) -> String {
        use crate::schema::quote_ident;
        format!(
            "{}.{}.{}",
            quote_ident(&self.catalog),
            quote_ident(&self.schema),
            quote_ident(table)
        )
    }
}
