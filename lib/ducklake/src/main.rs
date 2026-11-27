//! `ducklake`: serves a DuckLake over DuckDB's Quack protocol.
//!
//! The lake's metadata is a local DuckDB database (`catalog.duckdb`) and its
//! data is Parquet files, both under one directory (`/data` by default), which
//! is meant to be a volume. duckvector connects here and writes the tables.
//!
//! With `--http`, the same lake is also open to SQL over HTTP (see [`http`]),
//! which is simpler for the API to query than Quack: POST a query, get JSON
//! rows back.
//!
//! Quack and HTTP each run in a tokio task, until a signal or until either of
//! them fails, which stops the other.
//!
//! Prometheus metrics are at `/metrics` on `--metrics` (default
//! `0.0.0.0:9103`): the HTTP server's (see [`http`]), the process's CPU and
//! memory, and DuckDB's own memory and spill to disk, sampled every 5s
//! (`striem_gauge{name="duckdb_memory_bytes"|"duckdb_temporary_storage_bytes"}`).
//! Quack runs inside DuckDB, so its request times are measured by its client,
//! duckvector (`striem_request_duration_seconds{kind="quack"}`).
//!
//! Usage:
//!   ducklake --token <TOKEN> [--listen <quack:HOST:PORT>] [--data <DIR>]
//!            [--catalog-db <FILE>] [--data-path <DIR>] [--name <NAME>]
//!            [--tls-cert <PEM> --tls-key <PEM> | --disable-tls]
//!            [--http <HOST:PORT> [--http-auth <AUTH>]]
//!   ducklake --install-extensions
//!
//! Each flag also has an environment variable (`DUCKLAKE_*`).
//!
//! Quack serves plain HTTP on localhost and TLS on any other address, and so
//! does the HTTP server, with the same certificate. Without one, the server
//! makes a self-signed certificate on first start and keeps it in the data
//! directory (`tls/`), so its fingerprint, which clients pin, stays the same
//! across restarts.

mod http;
mod tls;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use duckdb::Connection;
use log::{error, info, warn};
use tokio::sync::watch;
use tokio::task::JoinSet;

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

SQL over HTTP (off unless --http is given):
  --http <HOST:PORT>    Where to serve it, such as 0.0.0.0:9495. It can read
                        and write the lake: anyone with the credential can
  --http-auth <AUTH>    `user:pass` for HTTP Basic auth, or a key that clients
                        send as X-API-Key [default: the --token]
  --http-timeout <SECS> The most time a request gets, waiting for a free slot
                        included; a query still running then is stopped
                        [default: 30]
  --http-max-queries <N>
                        The most queries that run at once; others wait for a
                        slot [default: 4]

  --metrics <ADDR>      Where to serve Prometheus metrics, or `off`
                        [default: 0.0.0.0:9103]

  --install-extensions  Download the extensions the server loads (quack,
                        ducklake, parquet, json, httpfs), then exit
                        (for image builds, so the server needs no network)
  -h, --help            Print this help

Environment fallbacks: DUCKLAKE_LISTEN, _TOKEN, _DATA, _CATALOG_DB, _DATA_PATH,
_NAME, _TLS_CERT, _TLS_KEY, _DISABLE_TLS (true/false), _HTTP, _HTTP_AUTH,
_HTTP_TIMEOUT, _HTTP_MAX_QUERIES, _METRICS.";

/// DuckLake reads and writes its data with parquet (and json for JSON columns),
/// and Quack's TLS takes its crypto from httpfs. DuckDB would download them on
/// first use, which an offline server cannot.
const EXTENSIONS: &str =
    "INSTALL quack; INSTALL ducklake; INSTALL parquet; INSTALL json; INSTALL httpfs;";

#[derive(Debug)]
struct Config {
    listen: String,
    token: String,
    catalog_db: PathBuf,
    data_path: PathBuf,
    name: String,
    tls: Tls,
    http: Option<Http>,
    metrics: Option<std::net::SocketAddr>,
}

/// The SQL-over-HTTP server.
#[derive(Debug, PartialEq)]
struct Http {
    host: String,
    port: u16,
    /// `user:pass` (Basic auth) or an X-API-Key.
    auth: String,
    limits: http::Limits,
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
    if std::env::args().any(|a| a == "--install-extensions") {
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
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
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(e) => {
            error!("starting the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(async {
        // Logging and metrics, which need the runtime.
        striem_telemetry::init("ducklake");
        if let Some(addr) = config.metrics {
            tokio::spawn(async move {
                if let Err(e) = striem_telemetry::serve_metrics(addr).await {
                    error!("metrics server failed: {e:#}");
                }
            });
        }
        serve(config).await
    }) {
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
    info!("installed the quack, ducklake, parquet, json and httpfs extensions");
    Ok(())
}

async fn serve(config: Config) -> Result<()> {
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
    let quack_remote = !is_localhost(&config.listen);
    let http_remote = config.http.as_ref().is_some_and(|h| !is_localhost_host(&h.host));
    let tls = if quack_remote || http_remote {
        tls_files(&conn, &config.tls)?
    } else {
        None
    };
    let mut options = String::new();
    if quack_remote {
        options.push_str(", allow_other_hostname = true");
        options.push_str(&match &tls {
            Some((cert, key)) => format!(
                ", ssl_cert_file = {}, ssl_key_file = {}",
                sql_string(&cert.display().to_string()),
                sql_string(&key.display().to_string())
            ),
            None => ", disable_ssl = true".to_string(),
        });
    }
    let quack_sql = format!(
        "CALL quack_serve({}, token = {}{options})",
        sql_string(&config.listen),
        sql_string(&config.token),
    );

    // Both listeners run until `stop` turns true. Each has its own connection
    // to the database, which shares the attached lake.
    let (stop_tx, stop) = watch::channel(false);
    tokio::spawn(sample_duckdb(conn.try_clone()?, stop.clone()));
    let mut tasks = JoinSet::new();
    let (quack_conn, listen) = (conn.try_clone()?, config.listen.clone());
    let quack_stop = stop.clone();
    tasks.spawn(async move {
        serve_quack(quack_conn, listen, quack_sql, quack_stop)
            .await
            .context("Quack")
    });
    if let Some(http) = config.http {
        let http_conn = conn.try_clone()?;
        let http_tls = tls.clone().filter(|_| http_remote);
        let http_stop = stop.clone();
        tasks.spawn(async move {
            http::serve(http_conn, http.host, http.port, http.auth, http.limits, http_tls, http_stop)
                .await
                .context("SQL over HTTP")
        });
    }

    // Until a signal, or until a listener ends, which it does only on failure.
    let mut result = tokio::select! {
        _ = wait_for_signal() => Ok(()),
        Some(ended) = tasks.join_next() => Err(task_error(ended)),
    };
    info!("shutting down...");
    let _ = stop_tx.send(true);
    while let Some(ended) = tasks.join_next().await {
        if let Err(e) = flatten(ended) {
            if result.is_ok() {
                result = Err(e);
            } else {
                error!("{e:#}");
            }
        }
    }
    tokio::task::spawn_blocking(move || {
        conn.execute_batch(&format!("DETACH {}", quote_ident(&config.name)))
            .context("closing the DuckLake")
    })
    .await??;
    if result.is_ok() {
        info!("ducklake stopped");
    }
    result
}

/// Serves Quack until `stop` turns true. `quack_serve` returns once it is
/// listening; the server then runs on DuckDB's threads until `quack_stop`.
async fn serve_quack(
    conn: Connection,
    listen: String,
    serve_sql: String,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let conn = tokio::task::spawn_blocking(move || -> Result<Connection> {
        let mut stmt = conn.prepare(&serve_sql)?;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
        drop(rows);
        drop(stmt);
        Ok(conn)
    })
    .await?
    .with_context(|| format!("serving on {listen}"))?;
    info!("... serving Quack on {listen}");

    let _ = stop.wait_for(|stop| *stop).await;
    tokio::task::spawn_blocking(move || {
        conn.execute_batch(&format!("CALL quack_stop({})", sql_string(&listen)))
    })
    .await?
    .context("stopping the server")
}

/// Every 5s until `stop`, sets gauges for DuckDB's memory: in use, and spilled
/// to temporary files (a sign that queries compete for memory), plus its
/// worker threads, which all queries (Quack and HTTP) share.
async fn sample_duckdb(conn: Connection, mut stop: watch::Receiver<bool>) {
    let conn = std::sync::Arc::new(std::sync::Mutex::new(conn));
    let mut warned = false;
    loop {
        let conn = conn.clone();
        let sample = tokio::task::spawn_blocking(move || -> Result<(i64, i64, i64)> {
            let conn = conn.lock().map_err(|_| anyhow::anyhow!("the connection is unusable"))?;
            Ok(conn.query_row(
                "SELECT coalesce(sum(memory_usage_bytes), 0)::BIGINT, \
                        coalesce(sum(temporary_storage_bytes), 0)::BIGINT, \
                        current_setting('threads')::BIGINT \
                 FROM duckdb_memory()",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .await;
        match sample {
            Ok(Ok((memory, temporary, threads))) => {
                let metrics = striem_telemetry::metrics();
                metrics.set_gauge("duckdb_memory_bytes", memory as f64);
                metrics.set_gauge("duckdb_temporary_storage_bytes", temporary as f64);
                metrics.set_gauge("duckdb_threads", threads as f64);
            }
            Ok(Err(e)) if !warned => {
                warn!("sampling DuckDB's memory failed (logged once): {e:#}");
                warned = true;
            }
            _ => {}
        }
        tokio::select! {
            _ = stop.wait_for(|stop| *stop) => return,
            _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
        }
    }
}

/// A listener's result, with a panic as an error.
fn flatten(ended: Result<Result<()>, tokio::task::JoinError>) -> Result<()> {
    ended.map_err(|e| anyhow::anyhow!("a listener panicked: {e}"))?
}

/// The error for a listener that ended before shutdown.
fn task_error(ended: Result<Result<()>, tokio::task::JoinError>) -> anyhow::Error {
    match flatten(ended) {
        Ok(()) => anyhow::anyhow!("a listener stopped unexpectedly"),
        Err(e) => e,
    }
}

/// The server's certificate and key, or `None` with TLS off. Makes the
/// self-signed pair if it is to be generated and does not exist yet.
fn tls_files(conn: &Connection, tls: &Tls) -> Result<Option<(PathBuf, PathBuf)>> {
    let (cert, key) = match tls {
        Tls::Disabled => {
            warn!(
                "TLS is off: the token and data cross the network in the clear; \
                 use this only on a network you trust"
            );
            return Ok(None);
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
    Ok(Some((cert, key)))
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
    let mut http = env("HTTP");
    let mut http_auth = env("HTTP_AUTH");
    let mut http_timeout = env("HTTP_TIMEOUT");
    let mut http_max_queries = env("HTTP_MAX_QUERIES");
    let mut metrics = env("METRICS");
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
            "--http" => http = Some(take("--http")?),
            "--http-auth" => http_auth = Some(take("--http-auth")?),
            "--http-timeout" => http_timeout = Some(take("--http-timeout")?),
            "--http-max-queries" => http_max_queries = Some(take("--http-max-queries")?),
            "--metrics" => metrics = Some(take("--metrics")?),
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
    let http = match http {
        None if http_auth.is_some() => return Err("--http-auth needs --http".to_string()),
        None => None,
        Some(addr) => {
            let (host, port) = parse_host_port(&addr)?;
            let auth = http_auth.unwrap_or_else(|| token.clone());
            if auth.is_empty() {
                return Err("--http-auth must not be empty".to_string());
            }
            let limits = http_limits(http_timeout.as_deref(), http_max_queries.as_deref())?;
            Some(Http { host, port, auth, limits })
        }
    };
    let metrics = match metrics.as_deref() {
        Some("off") => None,
        Some(addr) => Some(
            addr.parse()
                .map_err(|_| format!("--metrics must be HOST:PORT (an IP address) or off, not '{addr}'"))?,
        ),
        None => Some(([0, 0, 0, 0], 9103).into()),
    };
    Ok(Config {
        listen,
        token,
        catalog_db: data.join(catalog_db.unwrap_or_else(|| "catalog.duckdb".to_string())),
        data_path: data.join(data_path.unwrap_or_else(|| "parquet".to_string())),
        name: name.unwrap_or_else(|| "lake".to_string()),
        tls,
        http,
        metrics,
    })
}

/// The HTTP server's limits, from `--http-timeout` (seconds, fractions
/// allowed) and `--http-max-queries`.
fn http_limits(timeout: Option<&str>, max_queries: Option<&str>) -> Result<http::Limits, String> {
    let timeout = match timeout {
        None => std::time::Duration::from_secs(30),
        Some(secs) => secs
            .parse::<f64>()
            .ok()
            .filter(|s| s.is_finite() && *s > 0.0 && *s <= 86_400.0)
            .map(std::time::Duration::from_secs_f64)
            .ok_or_else(|| format!("--http-timeout must be a number of seconds, not '{secs}'"))?,
    };
    let max_queries = match max_queries {
        None => 4,
        Some(n) => n
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=1024).contains(n))
            .ok_or_else(|| format!("--http-max-queries must be from 1 to 1024, not '{n}'"))?,
    };
    Ok(http::Limits { timeout, max_queries })
}

/// Splits `HOST:PORT` (or `[V6]:PORT`) for `--http`.
fn parse_host_port(addr: &str) -> Result<(String, u16), String> {
    let bad = || format!("--http must be HOST:PORT, not '{addr}'");
    let (host, port) = match addr.strip_prefix('[') {
        Some(rest) => {
            let (host, port) = rest.split_once("]:").ok_or_else(bad)?;
            (host, port)
        }
        None => addr.rsplit_once(':').ok_or_else(bad)?,
    };
    if host.is_empty() {
        return Err(bad());
    }
    Ok((host.to_string(), port.parse().map_err(|_| bad())?))
}

/// Whether a `quack:HOST[:PORT]` address is on the loopback interface.
fn is_localhost(listen: &str) -> bool {
    let rest = listen.strip_prefix("quack:").unwrap_or(listen);
    let host = match rest.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => rest.rsplit_once(':').map_or(rest, |(host, _)| host),
    };
    is_localhost_host(host)
}

fn is_localhost_host(host: &str) -> bool {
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
    use super::{http_limits, is_localhost, parse_host_port};

    #[test]
    fn only_loopback_addresses_are_localhost() {
        assert!(is_localhost("quack:localhost:9494"));
        assert!(is_localhost("quack:127.0.0.1:9494"));
        assert!(is_localhost("quack:[::1]:9494"));
        assert!(is_localhost("quack:localhost"));
        assert!(!is_localhost("quack:0.0.0.0:9494"));
        assert!(!is_localhost("quack:ducklake:9494"));
    }

    #[test]
    fn http_addresses_split_into_host_and_port() {
        assert_eq!(parse_host_port("0.0.0.0:9495"), Ok(("0.0.0.0".into(), 9495)));
        assert_eq!(parse_host_port("[::1]:9495"), Ok(("::1".into(), 9495)));
        assert!(parse_host_port("9495").is_err());
        assert!(parse_host_port(":9495").is_err());
        assert!(parse_host_port("host:port").is_err());
    }

    #[test]
    fn http_limits_have_defaults_and_bounds() {
        let limits = http_limits(None, None).unwrap();
        assert_eq!((limits.timeout.as_secs(), limits.max_queries), (30, 4));
        let limits = http_limits(Some("2.5"), Some("16")).unwrap();
        assert_eq!((limits.timeout.as_millis(), limits.max_queries), (2500, 16));
        for (timeout, max) in [(Some("0"), None), (Some("-1"), None), (Some("soon"), None), (None, Some("0"))] {
            assert!(http_limits(timeout, max).is_err(), "{timeout:?} {max:?}");
        }
    }
}
