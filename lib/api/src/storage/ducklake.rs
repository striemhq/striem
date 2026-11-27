//! DuckLake storage. It reads the per-class OCSF tables that duckvector writes
//! (`lake.main.detection_finding`, ...), through the ducklake server's SQL over
//! HTTP (`lib/ducklake/src/http.rs`).
//!
//! The server takes a query in the request body and gives back `JSONEachRow`.
//! Unlike ClickHouse, it has no read-only mode and no bound parameters, so:
//! - StrIEM's own queries put only numbers it formats and SQL string literals
//!   it escapes into the SQL text; catalog and schema must be plain
//!   identifiers.
//! - A live search must be exactly one SELECT that reads only tables. The
//!   server's own parser checks this (`json_serialize_sql`), on the exact text
//!   that then runs, so a search cannot write the lake or reach files or the
//!   network through table functions.
//!
//! The server's certificate is usually self-signed, so the storage pins it: by
//! its PEM file (`tls_cert`, read when the storage first connects, since the
//! server may make it after the API starts) or its SHA-256 fingerprint
//! (`tls_fingerprint`). Without either, `https` checks the certificate against
//! the system's CA roots.

use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::OnceCell;

use crate::data::{Alert, StrIEMData};

use super::Storage;
use super::pinned_tls;

/// The OCSF class uid of a Detection Finding, which is what an alert is.
const DETECTION_FINDING: u32 = 2004;

/// How long one request can take.
const TIMEOUT: Duration = Duration::from_secs(40);

/// The most rows that one live search can return.
const MAX_SEARCH_ROWS: usize = 10_000;

#[derive(Serialize, Deserialize, Clone)]
pub struct DucklakeSettings {
    /// The SQL-over-HTTP endpoint, for example `https://ducklake:9495`.
    pub endpoint: String,
    /// The server's credential: its token (sent as `X-API-Key`), or
    /// `user:pass` for HTTP Basic auth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// The catalog the server attaches the lake as (default: `lake`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog: Option<String>,
    /// The schema that holds the tables (default: `main`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// The server's certificate (a PEM file) to pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert: Option<String>,
    /// The server certificate's SHA-256 fingerprint to pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_fingerprint: Option<String>,
}

pub struct Ducklake {
    id: String,
    settings: DucklakeSettings,
    /// Made on first use: a `tls_cert` file may not exist yet when the
    /// storage loads.
    client: OnceCell<reqwest::Client>,
}

/// Returns a setting, or `None` when it is empty.
fn set(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|v| !v.is_empty())
}

impl Ducklake {
    /// Makes the storage. The endpoint must be an `http` or `https` URL, the
    /// catalog and schema plain identifiers, and at most one TLS pin given.
    pub fn new(id: String, settings: DucklakeSettings) -> Result<Self> {
        let url = reqwest::Url::parse(&settings.endpoint)
            .with_context(|| format!("invalid DuckLake endpoint '{}'", settings.endpoint))?;
        if !matches!(url.scheme(), "http" | "https") {
            bail!("the DuckLake endpoint must be an http or https URL");
        }
        for (what, value) in [("catalog", &settings.catalog), ("schema", &settings.schema)] {
            if let Some(name) = set(value)
                && !is_identifier(name)
            {
                bail!("invalid DuckLake {what} name '{name}'");
            }
        }
        match (set(&settings.tls_cert), set(&settings.tls_fingerprint)) {
            (Some(_), Some(_)) => bail!("give tls_cert or tls_fingerprint, not both"),
            (None, Some(fingerprint)) => pinned_tls::check_fingerprint(fingerprint)?,
            _ => {}
        }
        Ok(Self {
            id,
            settings,
            client: OnceCell::new(),
        })
    }

    fn catalog(&self) -> &str {
        set(&self.settings.catalog).unwrap_or("lake")
    }

    fn schema(&self) -> &str {
        set(&self.settings.schema).unwrap_or("main")
    }

    /// The fully qualified name of a table in the lake.
    fn table(&self, name: &str) -> String {
        format!("\"{}\".\"{}\".\"{}\"", self.catalog(), self.schema(), name)
    }

    /// The table of Detection Findings, which duckvector names after the class.
    fn findings_table(&self) -> String {
        let name = striem_ocsf::class(DETECTION_FINDING).map_or("detection_finding", |c| c.name);
        self.table(name)
    }

    async fn client(&self) -> Result<&reqwest::Client> {
        self.client
            .get_or_try_init(|| async {
                let pin = match (
                    set(&self.settings.tls_cert),
                    set(&self.settings.tls_fingerprint),
                ) {
                    (Some(path), _) => Some(pinned_tls::fingerprint_of_pem_file(path)?),
                    (None, Some(fingerprint)) => Some(pinned_tls::parse_fingerprint(fingerprint)?),
                    (None, None) => None,
                };
                pinned_tls::http_client(pin, TIMEOUT)
            })
            .await
    }

    /// Runs `sql` and returns its rows.
    async fn query(&self, sql: &str) -> Result<Vec<Value>> {
        let mut request = self
            .client()
            .await?
            .post(&self.settings.endpoint)
            .query(&[("default_format", "JSONEachRow")])
            .body(sql.to_string());
        if let Some(token) = set(&self.settings.token) {
            request = match token.split_once(':') {
                Some((user, password)) => request.basic_auth(user, Some(password)),
                None => request.header("X-API-Key", token),
            };
        }

        let response = request
            .send()
            .await
            .with_context(|| format!("cannot reach DuckLake at {}", self.settings.endpoint))?;
        let status = response.status();
        let body = response.text().await?;
        if status == reqwest::StatusCode::UNAUTHORIZED {
            bail!("DuckLake refused the credential (check the token)");
        }
        if !status.is_success() {
            let message = body.trim();
            if is_missing_table(message) {
                return Err(MissingTable(message.to_string()).into());
            }
            bail!("DuckLake error ({status}): {message}");
        }

        body.lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).context("DuckLake gave a row that is not JSON"))
            .collect()
    }

    /// Runs `sql`, but reads a table that does not exist yet as no rows:
    /// duckvector makes each table when its first event arrives.
    async fn query_or_empty(&self, sql: &str) -> Result<Vec<Value>> {
        match self.query(sql).await {
            Err(e) if e.is::<MissingTable>() => Ok(Vec::new()),
            other => other,
        }
    }

    /// Checks that `sql` is one SELECT that reads only tables, with the
    /// server's own parser.
    async fn check_search(&self, sql: &str) -> Result<()> {
        let rows = self
            .query(&format!(
                "SELECT json_serialize_sql({}) AS tree",
                sql_string(sql)
            ))
            .await?;
        let tree = rows
            .first()
            .and_then(|row| row.get("tree"))
            .and_then(Value::as_str)
            .context("DuckLake did not parse the search")?;
        let tree: Value =
            serde_json::from_str(tree).context("DuckLake gave a parse tree that is not JSON")?;
        check_search_tree(&tree)
    }
}

/// The checks on a search's parse tree, from `json_serialize_sql`.
fn check_search_tree(tree: &Value) -> Result<()> {
    if tree.get("error").and_then(Value::as_bool) == Some(true) {
        let message = tree
            .get("error_message")
            .and_then(Value::as_str)
            .unwrap_or("the search is not valid SQL");
        if message.starts_with("Only SELECT") {
            bail!("live search runs only SELECT queries");
        }
        bail!("{message}");
    }
    let statements = tree
        .get("statements")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    if statements != 1 {
        bail!("live search runs one query at a time");
    }
    if let Some(function) = find_table_function(tree) {
        bail!("live search reads only tables, not table functions ({function})");
    }
    Ok(())
}

/// Returns the name of a table function anywhere in a parse tree.
fn find_table_function(node: &Value) -> Option<String> {
    match node {
        Value::Object(map) => {
            if map.get("type").and_then(Value::as_str) == Some("TABLE_FUNCTION") {
                let name = map
                    .get("function")
                    .and_then(|f| f.get("function_name"))
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                return Some(name.to_string());
            }
            map.values().find_map(find_table_function)
        }
        Value::Array(items) => items.iter().find_map(find_table_function),
        _ => None,
    }
}

/// A query read a table that does not exist.
#[derive(Debug)]
struct MissingTable(String);

impl std::fmt::Display for MissingTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MissingTable {}

fn is_missing_table(message: &str) -> bool {
    message.starts_with("Catalog Error: Table with name") && message.contains("does not exist")
}

/// Returns whether `name` is a plain SQL identifier.
fn is_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && name.len() <= 128
}

/// A SQL string literal. DuckDB strings have no backslash escapes, so doubling
/// the quotes is enough.
fn sql_string(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// The OCSF severity name for a `severity_id`.
fn severity_name(id: Option<i64>) -> &'static str {
    match id {
        Some(1) => "Informational",
        Some(2) => "Low",
        Some(3) => "Medium",
        Some(4) => "High",
        Some(5) => "Critical",
        Some(6) => "Fatal",
        Some(99) => "Other",
        _ => "Unknown",
    }
}

/// One row of the alerts query.
#[derive(Deserialize)]
struct AlertRow {
    id: Option<String>,
    time: Option<i64>,
    severity: Option<String>,
    severity_id: Option<i64>,
    title: Option<String>,
}

impl From<AlertRow> for Alert {
    fn from(row: AlertRow) -> Self {
        Alert {
            id: row.id.unwrap_or_default(),
            time: row
                .time
                .and_then(DateTime::<Utc>::from_timestamp_millis)
                .map(|t| t.to_rfc3339())
                .unwrap_or_default(),
            severity: row
                .severity
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| severity_name(row.severity_id).to_string()),
            title: row.title.unwrap_or_default(),
            extra: HashMap::new(),
        }
    }
}

#[tonic::async_trait]
impl StrIEMData for Ducklake {
    async fn list_alerts(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        limit: usize,
    ) -> Result<Vec<Alert>> {
        // duckvector stores `time` as a TIMESTAMP; the API speaks milliseconds.
        let sql = format!(
            "SELECT metadata.uid AS id, epoch_ms(time) AS time, severity, severity_id, \
                    finding_info.title AS title \
             FROM {} \
             WHERE time >= epoch_ms({}::BIGINT) AND time <= epoch_ms({}::BIGINT) \
             ORDER BY time DESC \
             LIMIT {}",
            self.findings_table(),
            start.timestamp_millis(),
            end.timestamp_millis(),
            limit,
        );
        self.query_or_empty(&sql)
            .await?
            .into_iter()
            .map(|row| Ok(serde_json::from_value::<AlertRow>(row)?.into()))
            .collect()
    }

    async fn get_alert(&self, id: &str, _file: Option<&str>) -> Result<Option<Value>> {
        // duckvector keys each table on `metadata.uid`, which is the alert id.
        let sql = format!(
            "SELECT * REPLACE (epoch_ms(time) AS time) FROM {} WHERE metadata.uid = {} LIMIT 1",
            self.findings_table(),
            sql_string(id),
        );
        Ok(self.query_or_empty(&sql).await?.pop())
    }

    async fn search(&self, query: &str, limit: usize) -> Result<Value> {
        let limit = limit.clamp(1, MAX_SEARCH_ROWS);
        let query = query.trim().trim_end_matches(';').trim_end();
        // The search is checked as it runs, inside the LIMIT: whatever it
        // contains, the server sees exactly the text it parsed. The newlines
        // end any `--` comment in the search before the closing parenthesis.
        let sql = format!("SELECT * FROM (\n{query}\n) LIMIT {limit}");
        self.check_search(&sql).await?;
        let mut rows = self.query(&sql).await?;
        rows.truncate(limit);
        Ok(Value::Array(rows))
    }
}

#[tonic::async_trait]
impl Storage for Ducklake {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn typename(&self) -> String {
        "ducklake".to_string()
    }

    fn name(&self) -> String {
        format!("DuckLake ({}.{})", self.catalog(), self.schema())
    }

    fn settings(&self) -> Value {
        serde_json::to_value(&self.settings).unwrap_or_default()
    }

    fn secret_keys(&self) -> &'static [&'static str] {
        &["token"]
    }

    /// Checks that the server responds and has the lake attached.
    async fn check(&self) -> Result<()> {
        let rows = self
            .query(&format!(
                "SELECT count(*) AS n FROM duckdb_databases() WHERE database_name = {}",
                sql_string(self.catalog())
            ))
            .await?;
        let attached = rows
            .first()
            .and_then(|r| r.get("n"))
            .and_then(Value::as_u64)
            .is_some_and(|n| n > 0);
        if !attached {
            bail!(
                "the DuckLake server has no catalog '{}' (its DUCKLAKE_NAME)",
                self.catalog()
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use serde_json::json;

    /// One request that the mock server received.
    #[derive(Clone, Debug)]
    struct Seen {
        sql: String,
        api_key: Option<String>,
        auth: Option<String>,
    }

    type Replies = Arc<Mutex<Vec<(u16, String)>>>;

    /// Starts a mock DuckLake HTTP server that gives `replies` in turn (the
    /// last one again once they run out), and records the requests.
    async fn mock(replies: &[(u16, &str)]) -> (String, Arc<Mutex<Vec<Seen>>>) {
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let replies: Replies = Arc::new(Mutex::new(
            replies
                .iter()
                .rev()
                .map(|(s, b)| (*s, b.to_string()))
                .collect(),
        ));
        let app = axum::Router::new()
            .route(
                "/",
                axum::routing::post(
                    move |State((seen, replies)): State<(Arc<Mutex<Vec<Seen>>>, Replies)>,
                          headers: axum::http::HeaderMap,
                          sql: String| async move {
                        let header = |name: &str| {
                            headers
                                .get(name)
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string)
                        };
                        seen.lock().unwrap().push(Seen {
                            sql,
                            api_key: header("x-api-key"),
                            auth: header("authorization"),
                        });
                        let mut replies = replies.lock().unwrap();
                        let (status, body) = if replies.len() > 1 {
                            replies.pop().unwrap()
                        } else {
                            replies[0].clone()
                        };
                        (axum::http::StatusCode::from_u16(status).unwrap(), body)
                    },
                ),
            )
            .with_state((seen.clone(), replies));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}"), seen)
    }

    fn storage(endpoint: &str) -> Ducklake {
        Ducklake::new(
            "s1".into(),
            serde_json::from_value(json!({ "endpoint": endpoint, "token": "tok12" })).unwrap(),
        )
        .unwrap()
    }

    /// A `json_serialize_sql` reply for a plain SELECT.
    const SELECT_TREE: &str = r#"{"tree":"{\"error\":false,\"statements\":[{\"node\":{\"type\":\"SELECT_NODE\",\"from_table\":{\"type\":\"BASE_TABLE\",\"table_name\":\"t\"}}}]}"}"#;

    #[tokio::test]
    async fn alerts_are_read_from_the_detection_finding_table() {
        let (endpoint, seen) = mock(&[(
            200,
            "{\"id\":\"a\",\"time\":1700000000000,\"severity\":\"High\",\"severity_id\":4,\"title\":\"Whoami\"}\n\
             {\"id\":\"b\",\"time\":1700000000001,\"severity\":null,\"severity_id\":5,\"title\":null}\n",
        )])
        .await;
        let start = DateTime::<Utc>::from_timestamp_millis(1_600_000_000_000).unwrap();
        let end = DateTime::<Utc>::from_timestamp_millis(1_800_000_000_000).unwrap();

        let alerts = storage(&endpoint)
            .list_alerts(start, end, 10)
            .await
            .unwrap();
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].id, "a");
        assert_eq!(alerts[0].title, "Whoami");
        assert!(alerts[0].time.starts_with("2023-11-14T22:13:20"));
        assert_eq!(alerts[1].severity, "Critical");

        let request = seen.lock().unwrap()[0].clone();
        assert!(
            request
                .sql
                .contains("FROM \"lake\".\"main\".\"detection_finding\"")
        );
        assert!(request.sql.contains("epoch_ms(1600000000000::BIGINT)"));
        assert!(request.sql.contains("LIMIT 10"));
        assert_eq!(request.api_key.as_deref(), Some("tok12"));
    }

    #[tokio::test]
    async fn a_table_that_does_not_exist_yet_has_no_alerts() {
        let (endpoint, _) = mock(&[(
            500,
            "Catalog Error: Table with name detection_finding does not exist!",
        )])
        .await;
        let now = Utc::now();
        assert!(
            storage(&endpoint)
                .list_alerts(now, now, 10)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            storage(&endpoint)
                .get_alert("x", None)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn an_alert_id_is_an_escaped_string_literal() {
        let (endpoint, seen) = mock(&[(200, "{\"class_uid\":2004,\"time\":1}\n")]).await;
        let alert = storage(&endpoint)
            .get_alert("x' OR '1'='1", None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(alert["class_uid"], 2004);
        let sql = seen.lock().unwrap()[0].sql.clone();
        assert!(sql.contains("metadata.uid = 'x'' OR ''1''=''1'"), "{sql}");
    }

    #[tokio::test]
    async fn search_checks_the_query_as_it_runs_it() {
        let (endpoint, seen) = mock(&[
            (200, SELECT_TREE),
            (200, "{\"n\":1}\n{\"n\":2}\n{\"n\":3}\n"),
        ])
        .await;
        let rows = storage(&endpoint)
            .search("SELECT n FROM t; ", 2)
            .await
            .unwrap();
        assert_eq!(rows, json!([{ "n": 1 }, { "n": 2 }]));

        let seen = seen.lock().unwrap();
        let wrapped = "SELECT * FROM (\nSELECT n FROM t\n) LIMIT 2";
        assert_eq!(
            seen[0].sql,
            format!("SELECT json_serialize_sql({}) AS tree", sql_string(wrapped))
        );
        assert_eq!(seen[1].sql, wrapped);
    }

    #[test]
    fn search_trees_that_could_change_or_leave_the_lake_are_refused() {
        let refuse = |tree: Value| check_search_tree(&tree).unwrap_err().to_string();
        assert!(refuse(json!({ "error": true, "error_message": "Only SELECT statements can be serialized to json!" }))
            .contains("only SELECT"));
        assert!(refuse(json!({ "error": false, "statements": [{}, {}] })).contains("one query"));
        let reads_a_file = json!({ "error": false, "statements": [{ "node": { "from_table": {
            "type": "TABLE_FUNCTION", "function": { "function_name": "read_csv" } } } }] });
        assert!(refuse(reads_a_file).contains("read_csv"));
        check_search_tree(&json!({ "error": false, "statements": [{ "node": {} }] })).unwrap();
    }

    #[tokio::test]
    async fn a_refused_search_never_runs() {
        let (endpoint, seen) = mock(&[(
            200,
            r#"{"tree":"{\"error\":true,\"error_message\":\"Only SELECT statements can be serialized to json!\"}"}"#,
        )])
        .await;
        assert!(storage(&endpoint).search("DROP TABLE t", 10).await.is_err());
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_credential_with_a_colon_is_basic_auth() {
        let (endpoint, seen) = mock(&[(200, "{\"n\":1}\n")]).await;
        let s = Ducklake::new(
            "s".into(),
            serde_json::from_value(json!({ "endpoint": endpoint, "token": "reader:pw" })).unwrap(),
        )
        .unwrap();
        s.check().await.unwrap();
        let request = seen.lock().unwrap()[0].clone();
        assert!(request.auth.unwrap().starts_with("Basic "));
        assert!(request.api_key.is_none());
    }

    #[tokio::test]
    async fn check_reports_a_missing_catalog_and_a_bad_token() {
        let (endpoint, _) = mock(&[(200, "{\"n\":0}\n")]).await;
        let err = storage(&endpoint).check().await.unwrap_err();
        assert!(err.to_string().contains("no catalog 'lake'"), "{err}");

        let (endpoint, _) = mock(&[(401, "Unauthorized")]).await;
        let err = storage(&endpoint).check().await.unwrap_err();
        assert!(err.to_string().contains("token"), "{err}");
    }

    /// Against a running ducklake server with `--http`, over TLS pinned to its
    /// certificate:
    ///
    /// ```text
    /// DUCKLAKE_TEST_ENDPOINT=https://127.0.0.1:9495 DUCKLAKE_TEST_TOKEN=... \
    /// DUCKLAKE_TEST_CERT=<data>/tls/server.pem \
    ///   cargo test -p striem_api against_a_running_server -- --ignored
    /// ```
    ///
    /// It makes a `detection_finding` table with one alert, unless one exists.
    #[tokio::test]
    #[ignore = "needs a running ducklake server"]
    async fn against_a_running_server() {
        let env = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
        let (endpoint, token, cert) = (
            env("DUCKLAKE_TEST_ENDPOINT"),
            env("DUCKLAKE_TEST_TOKEN"),
            env("DUCKLAKE_TEST_CERT"),
        );
        let lake = Ducklake::new(
            "e2e".into(),
            serde_json::from_value(
                json!({ "endpoint": endpoint, "token": token, "tls_cert": cert }),
            )
            .unwrap(),
        )
        .unwrap();
        lake.check().await.unwrap();

        // Writes go through the raw query; search refuses them.
        lake.query(
            "CREATE TABLE IF NOT EXISTS lake.main.detection_finding AS \
             SELECT TIMESTAMP '2026-11-27 10:00:00.123' AS time, 'High' AS severity, \
                    4 AS severity_id, {'uid': 'e2e-alert'} AS metadata, \
                    {'title': 'End to end'} AS finding_info, 2004 AS class_uid",
        )
        .await
        .unwrap();

        let start = DateTime::<Utc>::from_timestamp_millis(0).unwrap();
        let alerts = lake.list_alerts(start, Utc::now(), 10).await.unwrap();
        let alert = alerts
            .iter()
            .find(|a| a.id == "e2e-alert")
            .expect("the alert is listed");
        assert_eq!(alert.title, "End to end");
        assert!(
            alert.time.starts_with("2026-11-27T10:00:00.123"),
            "{}",
            alert.time
        );

        let full = lake.get_alert("e2e-alert", None).await.unwrap().unwrap();
        assert_eq!(full["time"], 1_795_773_600_123_i64);
        assert_eq!(full["finding_info"]["title"], "End to end");

        let rows = lake
            .search(
                "SELECT count(*) AS n FROM lake.main.detection_finding -- a comment",
                5,
            )
            .await
            .unwrap();
        assert!(rows[0]["n"].as_u64().unwrap() >= 1);

        for (search, refusal) in [
            // Inside the LIMIT these are not even valid SQL.
            ("DROP TABLE lake.main.detection_finding", "syntax error"),
            (
                "SELECT 1; DROP TABLE lake.main.detection_finding",
                "syntax error",
            ),
            (
                "SELECT 1) AS x; DROP TABLE lake.main.detection_finding; SELECT (1",
                "only SELECT",
            ),
            ("SELECT * FROM read_csv('/etc/passwd')", "read_csv"),
            (
                "SELECT * FROM ducklake_snapshots('lake')",
                "ducklake_snapshots",
            ),
        ] {
            let err = lake.search(search, 5).await.unwrap_err().to_string();
            assert!(err.contains(refusal), "{search}: {err}");
        }
        assert!(lake.get_alert("e2e-alert", None).await.unwrap().is_some());

        // Another certificate is refused before the token is sent.
        let other = Ducklake::new(
            "e2e".into(),
            serde_json::from_value(json!({
                "endpoint": endpoint, "token": token, "tls_fingerprint": "00".repeat(32)
            }))
            .unwrap(),
        )
        .unwrap();
        let err = format!("{:#}", other.check().await.unwrap_err());
        assert!(err.contains("cannot reach DuckLake"), "{err}");
    }

    #[test]
    fn bad_settings_are_rejected() {
        let make = |v: Value| Ducklake::new("s".into(), serde_json::from_value(v).unwrap());
        assert!(make(json!({ "endpoint": "not a url" })).is_err());
        assert!(make(json!({ "endpoint": "file:///etc/passwd" })).is_err());
        assert!(make(json!({ "endpoint": "https://d:9495", "catalog": "lake\"; DROP" })).is_err());
        assert!(make(json!({ "endpoint": "https://d:9495", "tls_fingerprint": "nope" })).is_err());
        assert!(
            make(json!({ "endpoint": "https://d:9495", "tls_cert": "/a", "tls_fingerprint": "b" }))
                .is_err()
        );
        // A missing certificate file is found when the storage connects, not
        // when it loads.
        assert!(
            make(json!({ "endpoint": "https://d:9495", "tls_cert": "/does/not/exist.pem" }))
                .is_ok()
        );
    }
}
