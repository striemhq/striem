//! The DuckLake writer: sorts each batch into tables, checks each event
//! against its class's row type, and upserts the batch over Quack.
//!
//! All remote SQL runs through `FROM quack_query('<server>', '<sql>', …)`. (A
//! Quack `ATTACH` exposes only the server's default database, and its
//! `remote.query(...)` runs DML twice.) `quack_query` takes several statements,
//! so a batch is one `BEGIN; MERGE ...; INSERT ...; COMMIT`, applied whole or
//! not at all.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use duckdb::Connection;
use log::{info, warn};
use serde_json::{Value, json};
use striem_common::event::Event;
use tokio::sync::mpsc;

use crate::config::{Config, Tls};
use crate::schema::{ClassSchema, Field, Type};
use crate::service::Job;

/// The table for events that do not fit an OCSF class table.
pub const UNKNOWN_TABLE: &str = "unknown";
const UNKNOWN_COLUMNS: &str = "data JSON, received_at TIMESTAMP, error VARCHAR";
const UNKNOWN_ROW: &str = "STRUCT(data JSON, received_at TIMESTAMP, error VARCHAR)";

/// How many events of a batch went where.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    pub ocsf: usize,
    pub unknown: usize,
}

/// One OCSF class's table, with its SQL precomputed.
struct Class {
    table: String,
    columns: String,
    row_type: String,
    fields: Vec<Field>,
}

/// An event that fits its class: the row to write, and the event as it came
/// (for the `unknown` table, in case the server still rejects the row).
struct Row {
    row: Value,
    original: Value,
}

/// A batch, sorted into tables.
#[derive(Default)]
struct Plan {
    classes: BTreeMap<i64, Vec<Row>>,
    /// `unknown` rows: `{data, received_at, error}`.
    unknown: Vec<Value>,
}

impl Plan {
    fn outcome(&self) -> Outcome {
        Outcome {
            ocsf: self.classes.values().map(Vec::len).sum(),
            unknown: self.unknown.len(),
        }
    }
}

/// The Quack server, and the TLS options every `quack_query` passes it.
struct Remote {
    server: String,
    /// `, disable_ssl = true`, `, ssl_fingerprint = '…'`, or nothing.
    options: String,
}

impl Remote {
    /// `FROM quack_query('<server>', '<sql>'<options>)`.
    fn query(&self, sql: &str) -> String {
        format!(
            "FROM quack_query({}, {}{})",
            sql_string(&self.server),
            sql_string(sql),
            self.options
        )
    }

    /// Runs `sql` on the server.
    fn run(&self, conn: &Connection, sql: &str) -> Result<()> {
        let mut stmt = conn.prepare(&self.query(sql))?;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
        Ok(())
    }
}

pub(crate) struct Writer {
    config: Config,
    classes: HashMap<i64, Class>,
    conn: Connection,
    remote: Remote,
    /// Tables known to exist on the server.
    created: HashSet<String>,
}

impl Writer {
    /// Connects to the Quack server, retrying (with backoff, up to 30s apart)
    /// until it can.
    pub fn connect_with_retry(config: Config, schemas: BTreeMap<i64, ClassSchema>) -> Writer {
        let mut delay = Duration::from_secs(1);
        let (conn, remote) = loop {
            match connect(&config) {
                Ok(connected) => break connected,
                Err(e) => {
                    warn!("cannot connect to {}: {e:#}; retrying in {delay:?}", config.server);
                    std::thread::sleep(delay);
                    delay = (delay * 2).min(Duration::from_secs(30));
                }
            }
        };
        let classes = schemas
            .into_iter()
            .map(|(uid, schema)| {
                let class = Class {
                    table: config.table(&schema.name),
                    columns: schema.column_ddl(),
                    row_type: schema.row_type().to_string(),
                    fields: schema.columns,
                };
                (uid, class)
            })
            .collect();
        Writer {
            config,
            classes,
            conn,
            remote,
            created: HashSet::new(),
        }
    }

    /// Writes each job's batch until the job channel closes.
    pub fn run(mut self, mut jobs: mpsc::Receiver<Job>) {
        while let Some(job) = jobs.blocking_recv() {
            let result = self.write(job.events);
            let _ = job.done.send(result);
        }
        info!("writer stopped");
    }

    /// Writes one batch. An error means the batch may not have been written, so
    /// Vector should resend it.
    fn write(&mut self, events: Vec<Event>) -> Result<Outcome> {
        let plan = self.plan(events)?;
        let err = match self.write_plan(&plan) {
            Ok(outcome) => return Ok(outcome),
            Err(e) => e,
        };
        // The tables may be gone (for example, after the lake was reset), so
        // check again on the next batch.
        self.created.clear();
        if let Err(ping) = self.remote("SELECT 1") {
            return Err(err.context(format!("the server is unreachable ({ping:#})")));
        }
        // The server is up, so something in the batch failed it. Write the
        // events one at a time, so that one bad event goes to `unknown`
        // instead of failing the rest.
        warn!("batch failed ({err:#}); writing its events one at a time");
        striem_telemetry::metrics().incr_events("batches_split", 1);
        self.write_one_by_one(plan)
    }

    fn write_one_by_one(&mut self, plan: Plan) -> Result<Outcome> {
        let mut outcome = Outcome::default();
        let mut unknown = plan.unknown;
        for (uid, rows) in plan.classes {
            for Row { row, original } in rows {
                let single = Plan {
                    classes: BTreeMap::from([(uid, vec![Row { row, original }])]),
                    unknown: Vec::new(),
                };
                match self.write_plan(&single) {
                    Ok(_) => outcome.ocsf += 1,
                    Err(e) => {
                        let Row { original, .. } = single.classes.into_values().flatten().next().expect("one row");
                        unknown.push(unknown_row(original, &format!("{e:#}")));
                    }
                }
            }
        }
        let rest = Plan {
            classes: BTreeMap::new(),
            unknown,
        };
        outcome.unknown = rest.unknown.len();
        if !rest.unknown.is_empty() {
            self.write_plan(&rest).context("writing to the unknown table")?;
        }
        Ok(outcome)
    }

    /// Sorts a batch into tables: each event that fits its class's row type
    /// is normalized to it, and every other event becomes an `unknown` row.
    fn plan(&self, events: Vec<Event>) -> Result<Plan> {
        let mut plan = Plan::default();
        for event in events {
            let original = event.data;
            let Some(uid) = original.get("class_uid").and_then(Value::as_i64) else {
                plan.unknown.push(unknown_row(original, "no class_uid"));
                continue;
            };
            let Some(class) = self.classes.get(&uid) else {
                plan.unknown.push(unknown_row(original, &format!("no OCSF schema for class_uid {uid}")));
                continue;
            };
            let mut row = original.clone();
            match normalize_row(&mut row, &class.fields) {
                Ok(()) => plan.classes.entry(uid).or_default().push(Row { row, original }),
                Err(e) => plan.unknown.push(unknown_row(original, &e)),
            }
        }

        // DuckDB decides which values are valid (a string in an INTEGER
        // column, a TINYINT out of range), so cast each class's rows locally
        // the way the server will. Check the whole batch at once, and go row
        // by row only if that fails.
        for (uid, rows) in std::mem::take(&mut plan.classes) {
            let class = &self.classes[&uid];
            let errors = self.check(class, &rows)?;
            let mut fits = Vec::with_capacity(rows.len());
            for (row, error) in rows.into_iter().zip(errors) {
                match error {
                    None => fits.push(row),
                    Some(e) => plan.unknown.push(unknown_row(row.original, &e)),
                }
            }
            let fits = dedupe(fits);
            if !fits.is_empty() {
                plan.classes.insert(uid, fits);
            }
        }
        Ok(plan)
    }

    /// Returns, for each row, why it fails to cast to the class's row type, or
    /// `None` if it casts.
    fn check(&self, class: &Class, rows: &[Row]) -> Result<Vec<Option<String>>> {
        let all = serde_json::to_string(&rows.iter().map(|r| &r.row).collect::<Vec<_>>())?;
        let mut batch = self
            .conn
            .prepare_cached(&format!("SELECT CAST(?::JSON AS {}[]) IS NOT NULL", class.row_type))?;
        if batch.query_row([all], |r| r.get::<_, bool>(0)).is_ok() {
            return Ok(vec![None; rows.len()]);
        }
        let mut one = self
            .conn
            .prepare_cached(&format!("SELECT CAST(?::JSON AS {}) IS NOT NULL", class.row_type))?;
        rows.iter()
            .map(|r| {
                let text = r.row.to_string();
                Ok(one.query_row([text], |r| r.get::<_, bool>(0)).err().map(|e| e.to_string()))
            })
            .collect()
    }

    /// Writes a plan in one transaction.
    fn write_plan(&mut self, plan: &Plan) -> Result<Outcome> {
        let mut sql = String::from("BEGIN;\n");
        for (uid, rows) in &plan.classes {
            let class = &self.classes[uid];
            ensure_table(&self.conn, &self.remote, &mut self.created, &class.table, &class.columns)?;
            sql.push_str(&merge_sql(&class.table, &class.row_type, rows)?);
            sql.push_str(";\n");
        }
        if !plan.unknown.is_empty() {
            let table = self.config.table(UNKNOWN_TABLE);
            ensure_table(&self.conn, &self.remote, &mut self.created, &table, UNKNOWN_COLUMNS)?;
            sql.push_str(&insert_unknown_sql(&table, &plan.unknown)?);
            sql.push_str(";\n");
        }
        sql.push_str("COMMIT");
        // The time the server takes to commit, which grows when other work on
        // the server (such as long SQL-over-HTTP queries) competes for it.
        let started = std::time::Instant::now();
        let result = self.remote(&sql);
        record_commit(&result, started.elapsed());
        result?;
        Ok(plan.outcome())
    }

    fn remote(&self, sql: &str) -> Result<()> {
        self.remote.run(&self.conn, sql)
    }
}

/// Records one commit over Quack: its time (`quack`/`commit`, by status), and
/// what kind of failure it was. A write conflict means another writer changed
/// the same table first; the batch is retried.
fn record_commit(result: &Result<()>, elapsed: Duration) {
    let metrics = striem_telemetry::metrics();
    let status = if result.is_ok() { 200 } else { 500 };
    metrics.record_latency("quack", "commit", status, elapsed.as_secs_f64());
    if let Err(e) = result {
        let message = format!("{e:#}");
        let kind = if message.contains("onflict") {
            "quack_commit_conflicts"
        } else {
            "quack_commit_failures"
        };
        metrics.incr_events(kind, 1);
    }
}

/// Opens the local DuckDB, loads Quack, registers the token, and checks that
/// the server has the catalog. The schema is created if it is missing.
fn connect(config: &Config) -> Result<(Connection, Remote)> {
    let conn = Connection::open_in_memory()?;
    conn.execute_batch("INSTALL quack; LOAD quack;")
        .context("loading the quack extension")?;
    // Every class has a prepared check (two statements); keep them all.
    conn.set_prepared_statement_cache_capacity(256);
    if let Some(token) = &config.token {
        conn.execute_batch(&format!(
            "CREATE OR REPLACE SECRET duckvector (TYPE quack, TOKEN {}, SCOPE {})",
            sql_string(token),
            sql_string(&config.server)
        ))
        .context("registering the Quack token")?;
    }
    let options = match &config.tls {
        Tls::System => String::new(),
        Tls::Disabled => ", disable_ssl = true".to_string(),
        Tls::Fingerprint(fp) => format!(", ssl_fingerprint = {}", sql_string(fp)),
        Tls::CertFile(path) => {
            let fp = cert_fingerprint(&conn, path)?;
            format!(", ssl_fingerprint = {}", sql_string(&fp))
        }
    };
    let remote = Remote {
        server: config.server.clone(),
        options,
    };
    let found: i64 = conn
        .query_row(
            &format!(
                "SELECT * {}",
                remote.query(&format!(
                    "SELECT count(*) FROM duckdb_databases() WHERE database_name = {}",
                    sql_string(&config.catalog)
                ))
            ),
            [],
            |r| r.get(0),
        )
        .context("querying the server")?;
    if found == 0 {
        bail!("the server has no catalog '{}' (ATTACH your DuckLake as it)", config.catalog);
    }
    remote.run(
        &conn,
        &format!(
            "CREATE SCHEMA IF NOT EXISTS {}.{}",
            crate::schema::quote_ident(&config.catalog),
            crate::schema::quote_ident(&config.schema)
        ),
    )?;
    Ok((conn, remote))
}

/// Returns the SHA-256 fingerprint of the first certificate in a PEM file: the
/// hash of its DER bytes, decoded from the base64 between the PEM markers.
fn cert_fingerprint(conn: &Connection, path: &std::path::Path) -> Result<String> {
    let pem = std::fs::read_to_string(path)
        .with_context(|| format!("reading the server certificate {}", path.display()))?;
    let body: String = pem
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN CERTIFICATE"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .collect();
    if body.is_empty() {
        bail!("no certificate in {}", path.display());
    }
    conn.query_row("SELECT upper(sha256(from_base64(?)))", [body], |r| r.get(0))
        .with_context(|| format!("hashing the certificate in {}", path.display()))
}

fn ensure_table(
    conn: &Connection,
    remote: &Remote,
    created: &mut HashSet<String>,
    table: &str,
    columns: &str,
) -> Result<()> {
    if created.contains(table) {
        return Ok(());
    }
    remote
        .run(conn, &format!("CREATE TABLE IF NOT EXISTS {table} ({columns})"))
        .with_context(|| format!("creating {table}"))?;
    created.insert(table.to_string());
    Ok(())
}

/// An SQL string literal.
fn sql_string(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// The upsert of a class's rows, on `metadata.uid`. (A row with no uid is
/// always inserted.)
fn merge_sql(table: &str, row_type: &str, rows: &[Row]) -> Result<String> {
    let json = serde_json::to_string(&rows.iter().map(|r| &r.row).collect::<Vec<_>>())?;
    Ok(format!(
        "MERGE INTO {table} AS t USING (SELECT unnest(CAST({}::JSON AS {row_type}[]), max_depth := 2)) AS src \
         ON t.metadata.uid = src.metadata.uid \
         WHEN MATCHED THEN UPDATE SET * WHEN NOT MATCHED THEN INSERT *",
        sql_string(&json)
    ))
}

fn insert_unknown_sql(table: &str, rows: &[Value]) -> Result<String> {
    Ok(format!(
        "INSERT INTO {table} SELECT unnest(CAST({}::JSON AS {UNKNOWN_ROW}[]), max_depth := 2)",
        sql_string(&serde_json::to_string(rows)?)
    ))
}

fn unknown_row(data: Value, error: &str) -> Value {
    json!({
        "data": data,
        "received_at": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
        "error": error,
    })
}

/// Keeps the last row for each `metadata.uid`, in first-seen order: a
/// `MERGE` would insert both copies of a new key.
fn dedupe(rows: Vec<Row>) -> Vec<Row> {
    let mut out: Vec<Row> = Vec::with_capacity(rows.len());
    let mut seen: HashMap<String, usize> = HashMap::new();
    for row in rows {
        let uid = row.row.pointer("/metadata/uid").and_then(Value::as_str).map(str::to_string);
        match uid {
            Some(uid) => match seen.get(&uid) {
                Some(&i) => out[i] = row,
                None => {
                    seen.insert(uid, out.len());
                    out.push(row);
                }
            },
            None => out.push(row),
        }
    }
    out
}

/// Fits an event to its class's columns: fills in the missing fields with
/// null (DuckDB's JSON cast wants every key), turns epoch-millisecond
/// timestamps into ISO strings (it does not cast numbers to TIMESTAMP), and
/// rejects fields the schema does not have and objects or lists where it
/// wants a value. The error names the field.
fn normalize_row(row: &mut Value, columns: &[Field]) -> Result<(), String> {
    normalize_struct(row, columns).map_err(|e| e.to_string())
}

/// A normalization error, and the path to it (built innermost first).
#[derive(Debug)]
struct PathError {
    path: Vec<String>,
    message: String,
}

impl std::fmt::Display for PathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let path: Vec<&str> = self.path.iter().rev().map(String::as_str).collect();
        write!(f, "{}: {}", path.join("."), self.message)
    }
}

fn fail(message: impl Into<String>) -> PathError {
    PathError {
        path: Vec::new(),
        message: message.into(),
    }
}

fn at(segment: impl Into<String>) -> impl FnOnce(PathError) -> PathError {
    let segment = segment.into();
    move |mut e| {
        e.path.push(segment);
        e
    }
}

fn normalize_struct(value: &mut Value, fields: &[Field]) -> Result<(), PathError> {
    let map = match value {
        Value::Null => return Ok(()),
        Value::Object(map) => map,
        other => return Err(fail(format!("expected an object, found {}", kind(other)))),
    };
    if let Some(extra) = map.keys().find(|k| !fields.iter().any(|f| &f.name == *k)) {
        return Err(at(extra.clone())(fail("not in the OCSF schema")));
    }
    for field in fields {
        match map.get_mut(&field.name) {
            Some(v) => normalize(v, &field.ty).map_err(at(field.name.clone()))?,
            None => {
                map.insert(field.name.clone(), Value::Null);
            }
        }
    }
    Ok(())
}

fn normalize(value: &mut Value, ty: &Type) -> Result<(), PathError> {
    match (ty, &*value) {
        (_, Value::Null) | (Type::Json, _) => Ok(()),
        (Type::Struct(fields), _) => normalize_struct(value, fields),
        (Type::List(inner), Value::Array(_)) => {
            let Value::Array(items) = value else { unreachable!() };
            for (i, item) in items.iter_mut().enumerate() {
                normalize(item, inner).map_err(at(format!("[{i}]")))?;
            }
            Ok(())
        }
        (Type::List(_), other) => Err(fail(format!("expected a list, found {}", kind(other)))),
        (Type::Timestamp, Value::Number(n)) => {
            let ms = n
                .as_i64()
                .or_else(|| n.as_f64().map(|f| f as i64))
                .ok_or_else(|| fail(format!("timestamp {n} out of range")))?;
            let time = chrono::DateTime::from_timestamp_millis(ms)
                .ok_or_else(|| fail(format!("timestamp {ms} out of range")))?;
            *value = Value::String(time.to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
            Ok(())
        }
        (_, Value::Object(_) | Value::Array(_)) => {
            Err(fail(format!("expected {ty}, found {}", kind(value))))
        }
        _ => Ok(()),
    }
}

fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "a list",
        Value::Object(_) => "an object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::parse;

    const SCHEMA: &str = r#"
message thing {
  required int32 class_uid;
  required int64 time (TIMESTAMP(MILLIS,true));
  optional binary note (STRING);
  optional binary unmapped (JSON);
  optional group metadata {
    optional binary uid (STRING);
    optional group labels (LIST) {
      repeated group list {
        optional binary element (STRING);
      }
    }
  }
  optional group observables (LIST) {
    repeated group list {
      optional group element {
        optional binary name (STRING);
        optional int32 type_id (INTEGER(8,true));
      }
    }
  }
}
"#;

    fn fields() -> Vec<Field> {
        parse(SCHEMA).unwrap().columns
    }

    #[test]
    fn normalizing_fills_in_fields_and_converts_timestamps() {
        let mut row = json!({
            "class_uid": 1,
            "time": 1_700_000_000_123_i64,
            "metadata": {"uid": "a"},
            "unmapped": {"anything": [1, {"goes": true}]},
            "observables": [{"name": "x"}],
        });
        normalize_row(&mut row, &fields()).unwrap();
        assert_eq!(
            row,
            json!({
                "class_uid": 1,
                "time": "2023-11-14T22:13:20.123Z",
                "note": null,
                "unmapped": {"anything": [1, {"goes": true}]},
                "metadata": {"uid": "a", "labels": null},
                "observables": [{"name": "x", "type_id": null}],
            })
        );
    }

    #[test]
    fn normalizing_names_the_field_that_does_not_fit() {
        let err = |mut row: Value| normalize_row(&mut row, &fields()).unwrap_err();
        assert_eq!(err(json!({"bogus": 1})), "bogus: not in the OCSF schema");
        assert_eq!(
            err(json!({"observables": [{"name": "x"}, {"oops": 1}]})),
            "observables.[1].oops: not in the OCSF schema"
        );
        assert_eq!(err(json!({"note": {"a": 1}})), "note: expected VARCHAR, found an object");
        assert_eq!(err(json!({"metadata": "x"})), "metadata: expected an object, found a string");
        assert_eq!(err(json!({"metadata": {"labels": "x"}})), "metadata.labels: expected a list, found a string");
        assert_eq!(err(json!([1])), ": expected an object, found a list");
    }

    fn row(v: Value) -> Row {
        Row {
            row: v.clone(),
            original: v,
        }
    }

    #[test]
    fn dedupe_keeps_the_last_row_per_uid() {
        let rows = vec![
            row(json!({"metadata": {"uid": "a"}, "n": 1})),
            row(json!({"metadata": {"uid": null}, "n": 2})),
            row(json!({"metadata": {"uid": "b"}, "n": 3})),
            row(json!({"metadata": {"uid": "a"}, "n": 4})),
            row(json!({"n": 5})),
        ];
        let n: Vec<i64> = dedupe(rows).iter().map(|r| r.row["n"].as_i64().unwrap()).collect();
        assert_eq!(n, [4, 2, 3, 5]);
    }

    #[test]
    fn sql_quotes_strings_twice_over() {
        let sql = merge_sql(r#""lake"."main"."thing""#, "STRUCT(note VARCHAR)", &[row(json!({"note": "it's"}))]).unwrap();
        assert_eq!(
            sql,
            r#"MERGE INTO "lake"."main"."thing" AS t USING (SELECT unnest(CAST('[{"note":"it''s"}]'::JSON AS STRUCT(note VARCHAR)[]), max_depth := 2)) AS src ON t.metadata.uid = src.metadata.uid WHEN MATCHED THEN UPDATE SET * WHEN NOT MATCHED THEN INSERT *"#
        );
        let remote = Remote {
            server: "quack:h:1".into(),
            options: ", disable_ssl = true".into(),
        };
        assert_eq!(
            remote.query("SELECT 'it''s'"),
            "FROM quack_query('quack:h:1', 'SELECT ''it''''s''', disable_ssl = true)"
        );
    }

    /// A self-signed certificate (`openssl req -x509 -newkey rsa:2048`), and
    /// its fingerprint from `openssl x509 -noout -fingerprint -sha256`.
    const TEST_CERT: &str = "\
-----BEGIN CERTIFICATE-----
MIIDBzCCAe+gAwIBAgIUQ8nQ2MqMnGJaDzH8NbZ/1bUGG0cwDQYJKoZIhvcNAQEL
BQAwEzERMA8GA1UEAwwIZHVja2xha2UwHhcNMjYxMTI1MjA0NDEwWhcNMjcxMTI1
MjA0NDEwWjATMREwDwYDVQQDDAhkdWNrbGFrZTCCASIwDQYJKoZIhvcNAQEBBQAD
ggEPADCCAQoCggEBAMS6KZU5Gxykh/FKfZauBp8J4fJS7uBlo4nJ/47UPYfDuS/c
Xg+TP48o7Zy6hYBZuIbpPMhm1KRTC4w64OGRgaIQlKtyEmrvsAZOcaBVw0LlBwDp
qmDBTXPaK/oLfgwxKowwMGgymzsAKygZX9uARYUyEfVa8+mZ3W5kqgJ/4/PmWOfr
oog84mj2reZUXZf7SbOA10sdiu+Yenhhg/1Q4G6rG1h0EGcG2XgSS/RlzgrRbEru
VkNDlV3DKHjW4icZOg9g+87Ea08Qrc85GyMebSs1dTnjUUjYNixKA/IjUepl8YsH
wn0fUXkYdbQZ6qXbr0P3ofF57ylo7z8IWEbnNHsCAwEAAaNTMFEwHQYDVR0OBBYE
FJuK5/3v9k4hsyNG70UvcbMl9RLhMB8GA1UdIwQYMBaAFJuK5/3v9k4hsyNG70Uv
cbMl9RLhMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAGYrCfJb
oXm4l9TNAU7is5IwQ2MyhYsDg7KMw6ls7eH+NrbpcDLEfcFiPgKZjIqk/NpDWxas
dFBhTHieA4WQyxebPQH4BVOJp8Ixsm167e0/SkVHAWujjgoWmqXtU/8fvCoNIe/A
3DJZhzW6galDP2ExZimr0lSDotSWiM4YhczJVAstKQH/hbEhfAV2wVa5Igw92MgU
7BkFHk839o4xY8MME7KZ9GNca5hv4yleizGReJuA1A+hzUKeJ1p+UKYGBcc9Cf3P
8/Ja5pniifL8hn+NLlQrNr1a+vEBQdWHhtBQg6D16UHB4SPXKhS/0yEon1zRfQYq
lb8IXvV5DsrxnbA=
-----END CERTIFICATE-----
";
    const TEST_CERT_FINGERPRINT: &str = "80976E7D0961754D419B14296839EC766F9C478CD54A8D8101A90E1859278940";

    #[test]
    fn a_pem_certificate_hashes_to_its_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.pem");
        std::fs::write(&path, format!("leading text\n{TEST_CERT}")).unwrap();
        let conn = Connection::open_in_memory().unwrap();
        assert_eq!(cert_fingerprint(&conn, &path).unwrap(), TEST_CERT_FINGERPRINT);
        std::fs::write(&path, "not a certificate").unwrap();
        assert!(cert_fingerprint(&conn, &path).is_err());
        assert!(cert_fingerprint(&conn, &dir.path().join("missing.pem")).is_err());
    }

    #[test]
    fn the_local_check_finds_values_duckdb_rejects() {
        let schema = parse(SCHEMA).unwrap();
        let class = Class {
            table: "t".into(),
            columns: schema.column_ddl(),
            row_type: schema.row_type().to_string(),
            fields: schema.columns,
        };
        let conn = Connection::open_in_memory().unwrap();
        let writer = Writer {
            config: Config {
                input: ([127, 0, 0, 1], 0).into(),
                server: "quack:localhost".into(),
                token: None,
                tls: Tls::System,
                catalog: "lake".into(),
                schema: "main".into(),
                schemas: ".".into(),
            },
            classes: HashMap::new(),
            conn,
            remote: Remote {
                server: "quack:localhost".into(),
                options: String::new(),
            },
            created: HashSet::new(),
        };
        let mut rows: Vec<Row> = [
            json!({"class_uid": 1, "time": 1_700_000_000_000_i64}),
            json!({"class_uid": "notint"}),
            json!({"observables": [{"type_id": 1000}]}),
        ]
        .into_iter()
        .map(row)
        .collect();
        for r in &mut rows {
            normalize_row(&mut r.row, &class.fields).unwrap();
        }
        let errors = writer.check(&class, &rows).unwrap();
        assert!(errors[0].is_none(), "{errors:?}");
        assert!(errors[1].is_some(), "{errors:?}");
        assert!(errors[2].is_some(), "{errors:?}");
        assert!(writer.check(&class, &rows[..1]).unwrap()[0].is_none());
    }
}
