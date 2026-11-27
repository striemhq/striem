//! `duckvector`: a StrIEM sink. Vector sends it OCSF events over the Vector
//! protocol, and it upserts them into DuckLake tables over DuckDB's Quack
//! protocol.
//!
//! Usage:
//!   duckvector --server <quack:HOST[:PORT]> --schemas <ROOT> [--input <ADDR>]
//!              [--token <TOKEN>] [--catalog <NAME>] [--schema <NAME>]
//!              [--tls-cert <PEM> | --tls-fingerprint <SHA256> | --disable-tls]
//!   duckvector --install-extensions
//!
//! Each flag also has an environment variable (`DUCKVECTOR_*`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use log::{error, info};
use striem_common::SysMessage;
use striem_duckvector::{Config, config::Tls};
use tokio::sync::broadcast;

const USAGE: &str = "\
Usage: duckvector --server <quack:HOST[:PORT]> --schemas <ROOT> [options]
       duckvector --install-extensions

Options:
  --server <URL>     Quack server, e.g. quack:ducklake:9494 (required)
  --schemas <ROOT>   StrIEM's schema root, the directory that holds parquet/;
                     duckvector reads the schemas for its OCSF version under it
                     (required; falls back to STRIEM_SCHEMA_ROOT)
  --input <ADDR>     Vector ingest bind address [default: 0.0.0.0:9200]
  --token <TOKEN>    Quack auth token (prefer DUCKVECTOR_TOKEN)
  --catalog <NAME>   DuckLake catalog name on the server [default: lake]
  --schema <NAME>    Schema in that catalog [default: main]

TLS (Quack uses TLS for every host but localhost; by default the server's
certificate must be signed by a CA the system trusts):
  --tls-cert <PEM>   Pin the certificate in this file, e.g. the one the ducklake
                     server generated (its data volume's tls/server.pem)
  --tls-fingerprint <SHA256>
                     Pin this certificate fingerprint (hex, colons optional)
  --disable-tls      Plain HTTP, for a server started with --disable-tls

  --install-extensions
                     Download DuckDB's quack extension, then exit (for image
                     builds, so the service needs no network)
  -h, --help         Print this help

Environment fallbacks: DUCKVECTOR_SERVER, _SCHEMAS, _INPUT, _TOKEN, _CATALOG,
_SCHEMA, _TLS_CERT, _TLS_FINGERPRINT, _DISABLE_TLS (true/false), _METRICS
(metrics bind address, default 0.0.0.0:9102).";

fn main() -> ExitCode {
    if std::env::args().any(|a| a == "--install-extensions") {
        return match striem_duckvector::install_extensions() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("installing the quack extension failed: {e:#}");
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

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to start tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };

    runtime.block_on(async move {
        striem_telemetry::init("duckvector");

        let metrics_addr: SocketAddr = std::env::var("DUCKVECTOR_METRICS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| ([0, 0, 0, 0], 9102).into());
        tokio::spawn(async move {
            if let Err(e) = striem_telemetry::serve_metrics(metrics_addr).await {
                error!("metrics server failed: {e}");
            }
        });

        let (sys, _) = broadcast::channel::<SysMessage>(16);
        let shutdown = sys.clone();
        tokio::spawn(async move {
            wait_for_signal().await;
            info!("shutdown signal received");
            let _ = shutdown.send(SysMessage::Shutdown);
        });

        match striem_duckvector::run(config, sys).await {
            Ok(()) => {
                info!("duckvector stopped");
                ExitCode::SUCCESS
            }
            Err(e) => {
                error!("duckvector failed: {e:#}");
                ExitCode::FAILURE
            }
        }
    })
}

/// Waits for an OS shutdown signal (SIGINT, or SIGTERM on Unix).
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
    let env = |name: &str| std::env::var(format!("DUCKVECTOR_{name}")).ok().filter(|v| !v.is_empty());
    let mut server = env("SERVER");
    let mut schemas = env("SCHEMAS").or_else(|| std::env::var(striem_ocsf::schemas::ROOT_ENV).ok());
    let mut input = env("INPUT");
    let mut token = env("TOKEN");
    let mut catalog = env("CATALOG");
    let mut schema = env("SCHEMA");
    let mut tls_cert = env("TLS_CERT");
    let mut tls_fingerprint = env("TLS_FINGERPRINT");
    let mut disable_tls = match env("DISABLE_TLS").as_deref() {
        None | Some("0" | "false" | "no") => false,
        Some("1" | "true" | "yes") => true,
        Some(other) => return Err(format!("DUCKVECTOR_DISABLE_TLS must be true or false, not '{other}'")),
    };

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut take = |name: &str| args.next().ok_or_else(|| format!("missing value for {name}"));
        match arg.as_str() {
            "--server" => server = Some(take("--server")?),
            "--schemas" => schemas = Some(take("--schemas")?),
            "--input" => input = Some(take("--input")?),
            "--token" => token = Some(take("--token")?),
            "--catalog" => catalog = Some(take("--catalog")?),
            "--schema" => schema = Some(take("--schema")?),
            "--tls-cert" => tls_cert = Some(take("--tls-cert")?),
            "--tls-fingerprint" => tls_fingerprint = Some(take("--tls-fingerprint")?),
            "--disable-tls" => disable_tls = true,
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }

    let server = server.ok_or("--server is required")?;
    if !server.starts_with("quack:") {
        return Err(format!("--server must be a quack: URL, not '{server}'"));
    }
    let tls = match (tls_cert, tls_fingerprint, disable_tls) {
        (None, None, false) => Tls::System,
        (Some(path), None, false) => Tls::CertFile(PathBuf::from(path)),
        (None, Some(fp), false) => Tls::Fingerprint(fp),
        (None, None, true) => Tls::Disabled,
        _ => return Err("use at most one of --tls-cert, --tls-fingerprint and --disable-tls".into()),
    };
    Ok(Config {
        input: input
            .unwrap_or_else(|| "0.0.0.0:9200".to_string())
            .parse()
            .map_err(|e| format!("invalid --input address: {e}"))?,
        server,
        token,
        tls,
        catalog: catalog.unwrap_or_else(|| "lake".to_string()),
        schema: schema.unwrap_or_else(|| "main".to_string()),
        // Deployments name only the schema root; the OCSF version's directory
        // under it comes from striem_ocsf, so a version bump needs no new flag.
        schemas: striem_ocsf::schemas::parquet_dir(PathBuf::from(
            schemas.ok_or("--schemas (or STRIEM_SCHEMA_ROOT) is required")?,
        )),
    })
}
