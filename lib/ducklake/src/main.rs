//! `ducklake`: serves a DuckLake over DuckDB's Quack protocol.
//!
//! The lake's metadata is a local DuckDB database (`catalog.duckdb`) and its
//! data is Parquet files, both under one directory (`/data` by default), which
//! is meant to be a volume. duckvector connects here and writes the tables.
//!
//! Usage:
//!   ducklake --token <TOKEN> [--listen <quack:HOST:PORT>] [--data <DIR>]
//!            [--catalog-db <FILE>] [--data-path <DIR>] [--name <NAME>]
//!            [--tls-cert <PEM> --tls-key <PEM> | --disable-tls]
//!   ducklake --install-extensions
//!
//! Each flag also has an environment variable (`DUCKLAKE_*`).
//!
//! Quack serves plain HTTP on localhost and TLS on any other address. Without
//! a certificate, the server makes a self-signed one on first start and keeps
//! it in the data directory (`tls/`), so its fingerprint, which clients pin,
//! stays the same across restarts.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use duckdb::Connection;
use log::{error, info, warn};

const USAGE: &str = "\
Usage: ducklake --token <TOKEN> [options]
       ducklake --install-extensions

Options:
  --listen <URL>        Quack address to serve on [default: quack:0.0.0.0:9494]
  --token <TOKEN>       The token clients must present, at least 4 characters
                        (required; prefer DUCKLAKE_TOKEN)
  --data <DIR>          The lake's directory, a volume [default: /data]
  --catalog-db <FILE>   The metadata database, relative to --data
                        [default: catalog.duckdb]
  --data-path <DIR>     Where the Parquet files go, relative to --data
                        [default: parquet]
  --name <NAME>         The catalog's name for clients [default: lake]

TLS (used on any address but localhost):
  --tls-cert <PEM>      The server certificate, with --tls-key. Without them the
                        server makes a self-signed pair in <--data>/tls on first
                        start and logs its fingerprint for clients to pin
  --tls-key <PEM>       The certificate's private key
  --disable-tls         Plain HTTP (the token then crosses the network in the
                        clear; only on a network you trust)

  --install-extensions  Download the quack and ducklake extensions, then exit
                        (for image builds, so the server needs no network)
  -h, --help            Print this help

Environment fallbacks: DUCKLAKE_LISTEN, _TOKEN, _DATA, _CATALOG_DB, _DATA_PATH,
_NAME, _TLS_CERT, _TLS_KEY, _DISABLE_TLS (true/false).";

const EXTENSIONS: &str = "INSTALL quack; INSTALL ducklake;";

#[derive(Debug)]
struct Config {
    listen: String,
    token: String,
    catalog_db: PathBuf,
    data_path: PathBuf,
    name: String,
    tls: Tls,
}

/// The server's TLS, on addresses other than localhost.
#[derive(Debug, PartialEq)]
enum Tls {
    /// A self-signed pair in this directory, made on first start.
    Generated(PathBuf),
    /// The certificate and key files given.
    Files { cert: PathBuf, key: PathBuf },
    /// Plain HTTP.
    Disabled,
}

/// The file names that `quack_generate_keys` writes.
const GENERATED_CERT: &str = "server.pem";
const GENERATED_KEY: &str = "private_key.pem";

fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    if std::env::args().any(|a| a == "--install-extensions") {
        return match install() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                error!("{e:#}");
                ExitCode::FAILURE
            }
        };
    }
    let config = match parse_config() {
        Ok(config) => config,
        Err(e) => {
            eprintln!("configuration error: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match serve(&config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("ducklake failed: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn install() -> Result<()> {
    let conn = Connection::open_in_memory()?;
    conn.execute_batch(EXTENSIONS).context("installing the extensions")?;
    info!("installed the quack and ducklake extensions");
    Ok(())
}

fn serve(config: &Config) -> Result<()> {
    for dir in [config.catalog_db.parent(), Some(config.data_path.as_path())].into_iter().flatten() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let conn = Connection::open_in_memory()?;
    conn.execute_batch(&format!("{EXTENSIONS} LOAD quack; LOAD ducklake;"))
        .context("loading the quack and ducklake extensions")?;

    // DuckLake wants DATA_PATH to end in a separator.
    let mut data_path = config.data_path.display().to_string();
    if !data_path.ends_with('/') {
        data_path.push('/');
    }
    conn.execute_batch(&format!(
        "ATTACH {} AS {} (DATA_PATH {})",
        sql_string(&format!("ducklake:{}", config.catalog_db.display())),
        quote_ident(&config.name),
        sql_string(&data_path),
    ))
    .with_context(|| format!("attaching the DuckLake at {}", config.catalog_db.display()))?;
    info!(
        "... DuckLake '{}': metadata {}, data {data_path}",
        config.name,
        config.catalog_db.display()
    );

    // Quack serves only localhost unless told otherwise. In a container the
    // server must take connections from other containers, so a non-localhost
    // listen address opts in, with TLS (Quack clients use TLS for any host but
    // localhost).
    let mut options = String::new();
    if !is_localhost(&config.listen) {
        options.push_str(", allow_other_hostname = true");
        options.push_str(&tls_options(&conn, &config.tls)?);
    }
    // quack_serve returns once it is listening; the server runs on DuckDB's
    // threads until quack_stop.
    let mut stmt = conn.prepare(&format!(
        "CALL quack_serve({}, token = {}{options})",
        sql_string(&config.listen),
        sql_string(&config.token),
    ))?;
    let mut rows = stmt.query([]).with_context(|| format!("serving on {}", config.listen))?;
    while rows.next()?.is_some() {}
    drop(rows);
    drop(stmt);
    info!("... serving on {}", config.listen);

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(wait_for_signal());
    info!("shutting down...");
    conn.execute_batch(&format!("CALL quack_stop({})", sql_string(&config.listen)))
        .context("stopping the server")?;
    conn.execute_batch(&format!("DETACH {}", quote_ident(&config.name)))
        .context("closing the DuckLake")?;
    info!("ducklake stopped");
    Ok(())
}

/// The `quack_serve` options for the server's TLS. Makes the self-signed pair
/// if it is to be generated and does not exist yet.
fn tls_options(conn: &Connection, tls: &Tls) -> Result<String> {
    let (cert, key) = match tls {
        Tls::Disabled => {
            warn!(
                "TLS is off: the Quack token and data cross the network in the clear; \
                 use this only on a network you trust"
            );
            return Ok(", disable_ssl = true".to_string());
        }
        Tls::Files { cert, key } => (cert.clone(), key.clone()),
        Tls::Generated(dir) => {
            let (cert, key) = (dir.join(GENERATED_CERT), dir.join(GENERATED_KEY));
            match (cert.exists(), key.exists()) {
                (true, true) => {}
                (false, false) => generate_keys(conn, dir)?,
                _ => anyhow::bail!(
                    "{} has only one of {GENERATED_CERT} and {GENERATED_KEY}; remove it to \
                     make a new pair (clients must then pin the new fingerprint)",
                    dir.display()
                ),
            }
            (cert, key)
        }
    };
    let fingerprint = cert_fingerprint(conn, &cert)?;
    info!(
        "... TLS certificate {}, SHA-256 fingerprint {fingerprint} (clients pin it: \
         duckvector --tls-cert or --tls-fingerprint)",
        cert.display()
    );
    Ok(format!(
        ", ssl_cert_file = {}, ssl_key_file = {}",
        sql_string(&cert.display().to_string()),
        sql_string(&key.display().to_string())
    ))
}

/// Makes a self-signed certificate and key in `dir`, the key readable only by
/// this user.
fn generate_keys(conn: &Connection, dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut stmt = conn.prepare(&format!(
        "FROM quack_generate_keys(directory := {})",
        sql_string(&dir.display().to_string())
    ))?;
    let mut rows = stmt.query([]).context("generating the TLS key pair")?;
    while rows.next()?.is_some() {}
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key = dir.join(GENERATED_KEY);
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restricting {}", key.display()))?;
    }
    info!("... generated a self-signed TLS certificate in {}", dir.display());
    Ok(())
}

/// Returns the SHA-256 fingerprint of the first certificate in a PEM file: the
/// hash of its DER bytes, decoded from the base64 between the PEM markers.
fn cert_fingerprint(conn: &Connection, path: &Path) -> Result<String> {
    let pem = std::fs::read_to_string(path)
        .with_context(|| format!("reading the TLS certificate {}", path.display()))?;
    let body: String = pem
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN CERTIFICATE"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .collect();
    if body.is_empty() {
        anyhow::bail!("no certificate in {}", path.display());
    }
    let hex: String = conn
        .query_row("SELECT upper(sha256(from_base64(?)))", [body], |r| r.get(0))
        .with_context(|| format!("hashing the certificate in {}", path.display()))?;
    // The colon form that openssl prints.
    Ok(hex
        .as_bytes()
        .chunks(2)
        .map(|pair| std::str::from_utf8(pair).unwrap_or_default())
        .collect::<Vec<_>>()
        .join(":"))
}

/// Waits for SIGINT, or SIGTERM on Unix.
async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn parse_config() -> Result<Config, String> {
    let env = |name: &str| std::env::var(format!("DUCKLAKE_{name}")).ok().filter(|v| !v.is_empty());
    let mut listen = env("LISTEN");
    let mut token = env("TOKEN");
    let mut data = env("DATA");
    let mut catalog_db = env("CATALOG_DB");
    let mut data_path = env("DATA_PATH");
    let mut name = env("NAME");
    let mut tls_cert = env("TLS_CERT");
    let mut tls_key = env("TLS_KEY");
    let mut disable_tls = match env("DISABLE_TLS").as_deref() {
        None | Some("0" | "false" | "no") => false,
        Some("1" | "true" | "yes") => true,
        Some(other) => return Err(format!("DUCKLAKE_DISABLE_TLS must be true or false, not '{other}'")),
    };

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut take = |flag: &str| args.next().ok_or_else(|| format!("missing value for {flag}"));
        match arg.as_str() {
            "--listen" => listen = Some(take("--listen")?),
            "--token" => token = Some(take("--token")?),
            "--data" => data = Some(take("--data")?),
            "--catalog-db" => catalog_db = Some(take("--catalog-db")?),
            "--data-path" => data_path = Some(take("--data-path")?),
            "--name" => name = Some(take("--name")?),
            "--tls-cert" => tls_cert = Some(take("--tls-cert")?),
            "--tls-key" => tls_key = Some(take("--tls-key")?),
            "--disable-tls" => disable_tls = true,
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }

    let listen = listen.unwrap_or_else(|| "quack:0.0.0.0:9494".to_string());
    if !listen.starts_with("quack:") {
        return Err(format!("--listen must be a quack: URL, not '{listen}'"));
    }
    let token = token.ok_or("--token is required")?;
    if token.len() < 4 {
        return Err("--token must be at least 4 characters".to_string());
    }
    let data = PathBuf::from(data.unwrap_or_else(|| "/data".to_string()));
    let tls = match (tls_cert, tls_key, disable_tls) {
        (None, None, false) => Tls::Generated(data.join("tls")),
        (Some(cert), Some(key), false) => Tls::Files {
            cert: cert.into(),
            key: key.into(),
        },
        (None, None, true) => Tls::Disabled,
        (Some(_), None, _) | (None, Some(_), _) => {
            return Err("--tls-cert and --tls-key go together".to_string());
        }
        (Some(_), Some(_), true) => return Err("--disable-tls with a certificate".to_string()),
    };
    Ok(Config {
        listen,
        token,
        catalog_db: data.join(catalog_db.unwrap_or_else(|| "catalog.duckdb".to_string())),
        data_path: data.join(data_path.unwrap_or_else(|| "parquet".to_string())),
        name: name.unwrap_or_else(|| "lake".to_string()),
        tls,
    })
}

/// Whether a `quack:HOST[:PORT]` address is on the loopback interface.
fn is_localhost(listen: &str) -> bool {
    let rest = listen.strip_prefix("quack:").unwrap_or(listen);
    let host = match rest.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => rest.rsplit_once(':').map_or(rest, |(host, _)| host),
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

fn sql_string(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn quote_ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}


#[cfg(test)]
mod tests {
    use super::is_localhost;

    #[test]
    fn only_loopback_addresses_are_localhost() {
        assert!(is_localhost("quack:localhost:9494"));
        assert!(is_localhost("quack:127.0.0.1:9494"));
        assert!(is_localhost("quack:[::1]:9494"));
        assert!(is_localhost("quack:localhost"));
        assert!(!is_localhost("quack:0.0.0.0:9494"));
        assert!(!is_localhost("quack:ducklake:9494"));
    }
}
