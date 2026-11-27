//! SQL over HTTP(S): the API's way into the lake.
//!
//! `POST /` with a query in the body runs it and answers with its rows as
//! `JSONEachRow`, one JSON object per line. Nested OCSF columns (structs,
//! lists, maps) come back as nested JSON. A failed query answers `500` with
//! DuckDB's error as plain text, and a missing or wrong credential `401`.
//! `GET /ping` answers `OK` without one, for health checks.
//!
//! Each request runs on its own connection to the server's database (a clone
//! of the one that has the lake attached), so requests run side by side and
//! one request's `SET` or `USE` does not reach the next. Queries name the
//! tables with the catalog (`lake.main.<table>`).
//!
//! [`Limits`] bound the load one client can put on the lake: at most
//! `max_queries` run at once, and a request gets `timeout` in all, waiting for
//! a slot included. A request that waits out its time answers `503`; a query
//! that runs out of time is interrupted and answers `504`, as does one whose
//! client hangs up (though it never hears so).
//!
//! The server reads and writes: anyone with the credential can change the
//! lake. The API keeps its live search to one SELECT on its side.
//!
//! Metrics (on ducklake's `/metrics`), so the load HTTP puts on the lake can
//! be read next to duckvector's Quack commit times:
//! - `striem_request_duration_seconds{kind="http"}`, by `route`: `wait` (for a
//!   slot), `run` (on DuckDB, until the query really ends, interrupted or
//!   not), and `request` (all of it), each by HTTP status;
//! - `striem_gauge{name="http_queries_running"|"http_queries_waiting"}`;
//! - `striem_events_total{kind=...}`: `http_queries`, `http_failed`,
//!   `http_busy`, `http_timeouts`, and `http_disconnects`.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use duckdb::Connection;
use duckdb::arrow::record_batch::RecordBatch;
use log::info;
use serde::Deserialize;
use tokio::sync::{Semaphore, watch};
use tokio::time::Instant;

/// How much one request, and all of them together, can take.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
    /// The most time a request gets, waiting for a slot included.
    pub timeout: Duration,
    /// The most queries that run at once.
    pub max_queries: usize,
}

/// What a client must present.
#[derive(Clone)]
enum Credential {
    /// The `X-API-Key` header.
    Key(String),
    /// HTTP Basic auth: the whole `Authorization` header value.
    Basic(String),
}

impl Credential {
    /// `user:pass` is Basic auth; anything else is a key.
    fn new(auth: &str) -> Self {
        if auth.contains(':') {
            let encoded = base64::engine::general_purpose::STANDARD.encode(auth);
            Credential::Basic(format!("Basic {encoded}"))
        } else {
            Credential::Key(auth.to_string())
        }
    }

    fn accepts(&self, headers: &HeaderMap) -> bool {
        let (name, expected) = match self {
            Credential::Key(key) => ("x-api-key", key),
            Credential::Basic(value) => (header::AUTHORIZATION.as_str(), value),
        };
        headers
            .get(name)
            .is_some_and(|given| constant_time_eq(given.as_bytes(), expected.as_bytes()))
    }
}

/// Compares in time that depends only on the lengths, so the comparison does
/// not tell an attacker how much of a guess was right.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Clone)]
struct AppState {
    /// The connection that has the lake attached; each request clones it.
    conn: Arc<Mutex<Connection>>,
    credential: Credential,
    /// One permit per query that may run.
    slots: Arc<Semaphore>,
    limits: Limits,
}

impl AppState {
    fn new(conn: Connection, auth: &str, limits: Limits) -> Self {
        Self {
            conn: Arc::new(Mutex::new(conn)),
            credential: Credential::new(auth),
            slots: Arc::new(Semaphore::new(limits.max_queries)),
            limits,
        }
    }
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/", post(query))
        .route("/ping", get(|| async { "OK" }))
        .with_state(state)
}

/// The one output format, which the API asks for by name.
#[derive(Deserialize)]
struct Params {
    default_format: Option<String>,
}

/// Serves SQL over HTTP on `host:port` until `stop` turns true, over TLS when
/// given the certificate and key.
pub async fn serve(
    conn: Connection,
    host: String,
    port: u16,
    auth: String,
    limits: Limits,
    tls: Option<(PathBuf, PathBuf)>,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let app = router(AppState::new(conn, &auth, limits));
    let tcp = tokio::net::TcpListener::bind((host.as_str(), port))
        .await
        .with_context(|| format!("listening on {host}:{port}"))?;
    let shutdown = async move {
        let _ = stop.wait_for(|stop| *stop).await;
    };
    match tls {
        Some((cert, key)) => {
            let config = crate::tls::server_config(&cert, &key)?;
            info!(
                "... SQL over HTTPS on {host}:{port} (up to {} queries at once, {}s each); \
                 it can read and write the lake",
                limits.max_queries,
                limits.timeout.as_secs_f64()
            );
            axum::serve(crate::tls::TlsListener::new(tcp, config), app)
                .with_graceful_shutdown(shutdown)
                .await
        }
        None => {
            info!(
                "... SQL over HTTP on {host}:{port} (up to {} queries at once, {}s each); \
                 it can read and write the lake",
                limits.max_queries,
                limits.timeout.as_secs_f64()
            );
            axum::serve(tcp, app).with_graceful_shutdown(shutdown).await
        }
    }
    .context("serving SQL over HTTP")
}

async fn query(
    State(state): State<AppState>,
    Query(params): Query<Params>,
    headers: HeaderMap,
    sql: String,
) -> Response {
    if !state.credential.accepts(&headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    if let Some(format) = params.default_format.filter(|f| f != "JSONEachRow") {
        return (
            StatusCode::BAD_REQUEST,
            format!("unsupported format '{format}' (only JSONEachRow)"),
        )
            .into_response();
    }
    let started = Instant::now();
    let response = limited(state, sql, started).await;
    metrics().record_latency("http", "request", response.status().as_u16(), started.elapsed().as_secs_f64());
    response
}

fn metrics() -> &'static striem_telemetry::Metrics {
    striem_telemetry::metrics()
}

/// Counts in a gauge while it lives.
struct Gauge(&'static str);

impl Gauge {
    fn up(name: &'static str) -> Self {
        metrics().add_gauge(name, 1.0);
        Gauge(name)
    }
}

impl Drop for Gauge {
    fn drop(&mut self) {
        metrics().add_gauge(self.0, -1.0);
    }
}

/// Runs a query within the limits.
async fn limited(state: AppState, sql: String, started: Instant) -> Response {
    let Limits { timeout, max_queries } = state.limits;
    let deadline = started + timeout;

    let waiting = Gauge::up("http_queries_waiting");
    let permit = tokio::time::timeout_at(deadline, state.slots.clone().acquire_owned()).await;
    drop(waiting);
    let waited = started.elapsed().as_secs_f64();
    let Ok(permit) = permit else {
        metrics().record_latency("http", "wait", 503, waited);
        metrics().incr_events("http_busy", 1);
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            format!(
                "busy: {max_queries} queries were running for all of the {}s this request had",
                timeout.as_secs_f64()
            ),
        )
            .into_response();
    };
    let Ok(permit) = permit else {
        return (StatusCode::SERVICE_UNAVAILABLE, "shutting down").into_response();
    };
    metrics().record_latency("http", "wait", 200, waited);
    metrics().incr_events("http_queries", 1);

    let conn = match state.conn.lock().map(|conn| conn.try_clone()) {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "the database connection is unusable")
                .into_response();
        }
    };
    // If this handler is dropped (the client hung up) or runs out of time,
    // the query stops. The connection is this request's own, so the interrupt
    // reaches no other query.
    let interrupt = InterruptOnDrop(Some(conn.interrupt_handle()));

    // DuckDB blocks, so the query runs off the async threads. It keeps the
    // permit until it has actually stopped, so an interrupted query still
    // counts against the limit until it ends.
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _running = Gauge::up("http_queries_running");
        let ran = std::time::Instant::now();
        let result = run(&conn, &sql);
        // An interrupted query fails, so its time here shows how long the
        // interrupt took to take effect, too.
        let status = if result.is_ok() { 200 } else { 500 };
        metrics().record_latency("http", "run", status, ran.elapsed().as_secs_f64());
        result
    });
    let result = match tokio::time::timeout_at(deadline, task).await {
        Ok(result) => result,
        Err(_) => {
            metrics().incr_events("http_timeouts", 1);
            interrupt.fire();
            return (
                StatusCode::GATEWAY_TIMEOUT,
                format!("the query ran out of its {}s and was stopped", timeout.as_secs_f64()),
            )
                .into_response();
        }
    };
    interrupt.disarm();
    match result {
        Ok(Ok(rows)) => ([(header::CONTENT_TYPE, "application/x-ndjson")], rows).into_response(),
        Ok(Err(message)) => {
            metrics().incr_events("http_failed", 1);
            (StatusCode::INTERNAL_SERVER_ERROR, message).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("the query failed: {e}")).into_response(),
    }
}

/// Interrupts a connection's query when fired, or when dropped unarmed (the
/// client hung up), unless disarmed first.
struct InterruptOnDrop(Option<Arc<duckdb::InterruptHandle>>);

impl InterruptOnDrop {
    fn disarm(mut self) {
        self.0 = None;
    }

    /// Interrupts the query now (it ran out of time).
    fn fire(mut self) {
        if let Some(handle) = self.0.take() {
            handle.interrupt();
        }
    }
}

impl Drop for InterruptOnDrop {
    fn drop(&mut self) {
        // Neither disarmed nor fired: the handler was dropped mid-query.
        if let Some(handle) = self.0.take() {
            metrics().incr_events("http_disconnects", 1);
            handle.interrupt();
        }
    }
}

/// Runs one statement and returns its rows as JSON lines.
fn run(conn: &Connection, sql: &str) -> Result<Vec<u8>, String> {
    let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
    let batches: Vec<RecordBatch> = stmt.query_arrow([]).map_err(|e| e.to_string())?.collect();
    to_json_lines(&batches).map_err(|e| e.to_string())
}

/// Writes record batches as `JSONEachRow`, nulls included, so each row has
/// every column.
fn to_json_lines(batches: &[RecordBatch]) -> Result<Vec<u8>, duckdb::arrow::error::ArrowError> {
    let mut out = Vec::new();
    let mut writer = arrow_json::WriterBuilder::new()
        .with_explicit_nulls(true)
        .build::<_, arrow_json::writer::LineDelimited>(&mut out);
    for batch in batches.iter().filter(|b| b.num_columns() > 0) {
        writer.write(batch)?;
    }
    writer.finish()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(conn: &Connection, sql: &str) -> Vec<serde_json::Value> {
        let out = run(conn, sql).unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn rows_come_back_as_json_lines_with_nested_columns() {
        let conn = Connection::open_in_memory().unwrap();
        let rows = lines(
            &conn,
            "SELECT 1 AS n, 'x' AS s, NULL::VARCHAR AS missing, {'uid': 'a1'} AS metadata, \
                    ['p', 'q'] AS labels, 9007199254740993::BIGINT AS big, \
                    epoch_ms(TIMESTAMP '2026-11-27 10:00:00.123') AS ms \
             FROM range(2)",
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0],
            serde_json::json!({
                "n": 1, "s": "x", "missing": null, "metadata": { "uid": "a1" },
                "labels": ["p", "q"], "big": 9007199254740993_i64, "ms": 1795773600123_i64
            })
        );
    }

    #[test]
    fn statements_without_rows_and_errors() {
        let conn = Connection::open_in_memory().unwrap();
        assert!(lines(&conn, "CREATE TABLE t (a INT)").len() <= 1);
        assert_eq!(lines(&conn, "INSERT INTO t VALUES (1), (2)"), [serde_json::json!({ "Count": 2 })]);
        assert!(lines(&conn, "SELECT * FROM t WHERE a > 5").is_empty());
        let err = run(&conn, "SELECT * FROM nope").unwrap_err();
        assert!(err.starts_with("Catalog Error: Table with name nope does not exist"), "{err}");
    }

    /// Sends one query to a router with these limits.
    async fn send(state: &AppState, sql: &str) -> (StatusCode, String) {
        use tower::ServiceExt;
        let request = axum::http::Request::post("/")
            .header("x-api-key", "tok12")
            .body(axum::body::Body::from(sql.to_string()))
            .unwrap();
        let response = router(state.clone()).oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    /// A query that runs for minutes unless interrupted.
    const SLOW: &str = "SELECT count(*) FROM range(1000000000000) a WHERE a % 7 = 3";

    fn limited(timeout_ms: u64, max_queries: usize) -> AppState {
        let limits = Limits {
            timeout: Duration::from_millis(timeout_ms),
            max_queries,
        };
        AppState::new(Connection::open_in_memory().unwrap(), "tok12", limits)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_slow_query_is_stopped_at_the_timeout_and_frees_its_slot() {
        let state = limited(500, 2);
        let started = std::time::Instant::now();
        let (status, body) = send(&state, SLOW).await;
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "{body}");
        assert!(started.elapsed() < Duration::from_secs(3));

        // The interrupt stops the query, which then gives its slot back.
        let freed = tokio::time::timeout(Duration::from_secs(10), async {
            while state.slots.available_permits() < 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(freed.is_ok(), "the interrupted query kept running");

        let (status, body) = send(&state, "SELECT 1 AS n").await;
        assert_eq!((status, body.trim()), (StatusCode::OK, r#"{"n":1}"#));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_that_finds_every_slot_taken_is_turned_away() {
        let state = limited(300, 1);
        let held = state.slots.clone().acquire_owned().await.unwrap();
        let (status, body) = send(&state, "SELECT 1").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.starts_with("busy: 1 queries"), "{body}");

        // A slot that frees up in time is taken.
        let state2 = state.clone();
        let waiting = tokio::spawn(async move { send(&state2, "SELECT 2 AS n").await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(held);
        assert_eq!(waiting.await.unwrap().0, StatusCode::OK);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn queries_beyond_the_limit_wait_their_turn() {
        let state = limited(5_000, 2);
        let started = std::time::Instant::now();
        let queries = (0..6).map(|_| {
            let state = state.clone();
            // About 100ms each.
            tokio::spawn(async move {
                send(&state, "SELECT count(*) AS n FROM range(40000000) a WHERE a % 7 = 3").await
            })
        });
        for query in queries.collect::<Vec<_>>() {
            assert_eq!(query.await.unwrap().0, StatusCode::OK);
        }
        assert_eq!(state.slots.available_permits(), 2);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn credentials() {
        let mut headers = HeaderMap::new();
        let key = Credential::new("tok12");
        assert!(!key.accepts(&headers));
        headers.insert("x-api-key", "tok1".parse().unwrap());
        assert!(!key.accepts(&headers));
        headers.insert("x-api-key", "tok12".parse().unwrap());
        assert!(key.accepts(&headers));

        let basic = Credential::new("reader:pw");
        assert!(!basic.accepts(&headers));
        headers.insert(header::AUTHORIZATION, "Basic cmVhZGVyOnB3".parse().unwrap());
        assert!(basic.accepts(&headers));
    }
}
