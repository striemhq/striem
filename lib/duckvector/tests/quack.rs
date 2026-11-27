//! End to end: a local Quack server with a DuckLake, duckvector in front of
//! it, and events pushed over the Vector protocol.
//!
//! Ignored by default: it downloads the quack and ducklake extensions.
//! Run it with `cargo test -p striem_duckvector -- --ignored`.

use std::path::Path;

use duckdb::Connection;
use serde_json::{Value, json};
use striem_common::{SysMessage, event::Event};
use striem_duckvector::Config;
use striem_vector::event::{EventWrapper, event_wrapper::Event as VectorEvent};
use striem_vector::vector::{PushEventsRequest, vector_client::VectorClient};
use tokio::sync::broadcast;

const TOKEN: &str = "test-token";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn serve(dir: &Path, port: u16) -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    let dir = dir.display();
    conn.execute_batch(&format!(
        "INSTALL quack; LOAD quack; INSTALL ducklake; LOAD ducklake;
         ATTACH 'ducklake:{dir}/meta.ducklake' AS lake (DATA_PATH '{dir}/data/');"
    ))
    .unwrap();
    conn.query_row(&format!("CALL quack_serve('quack:localhost:{port}', token = '{TOKEN}')"), [], |_| Ok(()))
        .unwrap();
    conn
}

fn rows(conn: &Connection, sql: &str) -> Vec<Value> {
    let mut stmt = conn.prepare(&format!("SELECT to_json(q)::VARCHAR FROM ({sql}) q")).unwrap();
    stmt.query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|s| serde_json::from_str(&s.unwrap()).unwrap())
        .collect()
}

async fn push(client: &mut VectorClient<tonic::transport::Channel>, events: Vec<Value>) {
    let events = events
        .into_iter()
        .map(|data| EventWrapper {
            event: Some(VectorEvent::Log(Event::from(data).into())),
        })
        .collect();
    client.push_events(PushEventsRequest { events }).await.unwrap();
}

fn api_activity(uid: &str, operation: &str) -> Value {
    json!({
        "class_uid": 6003,
        "category_uid": 6,
        "activity_id": 1,
        "type_uid": 600301,
        "severity_id": 1,
        "time": 1_700_000_000_123_i64,
        "api": {"operation": operation},
        "metadata": {"uid": uid, "version": striem_ocsf::VERSION, "product": {"name": "test"}},
        "unmapped": {"anything": ["goes", 1]},
    })
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "downloads DuckDB extensions"]
async fn events_are_upserted_and_misfits_go_to_unknown() {
    let lake = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(lake.path().join("data")).unwrap();
    let quack = free_port();
    let server = serve(lake.path(), quack);
    let db = server.try_clone().unwrap();

    let input: std::net::SocketAddr = ([127, 0, 0, 1], free_port()).into();
    let config = Config {
        input,
        server: format!("quack:localhost:{quack}"),
        token: Some(TOKEN.into()),
        // A localhost server speaks plain HTTP.
        tls: striem_duckvector::config::Tls::System,
        catalog: "lake".into(),
        schema: "main".into(),
        schemas: striem_ocsf::schemas::repo_parquet_dir(),
    };
    let (sys, _) = broadcast::channel(4);
    let service = tokio::spawn(striem_duckvector::run(config, sys.clone()));

    let mut client = loop {
        match VectorClient::connect(format!("http://{input}")).await {
            Ok(c) => break c,
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(200)).await,
        }
    };

    push(
        &mut client,
        vec![
            api_activity("a", "first"),
            api_activity("b", "only"),
            api_activity("a", "second"), // the same batch: last wins
            json!({"class_uid": 6003, "bogus": true}),
            json!({"hello": "world"}),
        ],
    )
    .await;
    push(&mut client, vec![api_activity("a", "third"), api_activity("c", "it's")]).await;

    let got = rows(&db, "SELECT metadata.uid AS uid, api.operation AS op, time FROM lake.main.api_activity ORDER BY 1");
    assert_eq!(
        got,
        [
            json!({"uid": "a", "op": "third", "time": "2023-11-14 22:13:20.123"}),
            json!({"uid": "b", "op": "only", "time": "2023-11-14 22:13:20.123"}),
            json!({"uid": "c", "op": "it's", "time": "2023-11-14 22:13:20.123"}),
        ]
    );
    let unmapped = rows(&db, "SELECT unmapped FROM lake.main.api_activity LIMIT 1");
    assert_eq!(unmapped[0]["unmapped"], json!({"anything": ["goes", 1]}));

    let unknown = rows(&db, "SELECT data, error FROM lake.main.unknown ORDER BY error");
    assert_eq!(unknown.len(), 2, "{unknown:?}");
    assert_eq!(unknown[0]["data"], json!({"class_uid": 6003, "bogus": true}));
    assert_eq!(unknown[0]["error"], "bogus: not in the OCSF schema");
    assert_eq!(unknown[1]["data"], json!({"hello": "world"}));
    assert_eq!(unknown[1]["error"], "no class_uid");

    // Each commit over Quack and each Vector batch is timed.
    let metrics = striem_telemetry::render();
    for series in [
        r#"kind="quack",route="commit",service="unknown",status="200""#,
        r#"kind="vector",route="push_events",service="unknown",status="200""#,
    ] {
        assert!(
            metrics.contains(&format!("striem_request_duration_seconds_count{{{series}}}")),
            "no {series} in:\n{metrics}"
        );
    }

    sys.send(SysMessage::Shutdown).unwrap();
    service.await.unwrap().unwrap();
    drop(db);
    server.execute_batch(&format!("CALL quack_stop('quack:localhost:{quack}')")).unwrap();
    // A debug build of DuckDB asserts, when this database closes, that the
    // (release-built) quack and ducklake extensions hold no memory, which
    // they do. The process is about to exit anyway.
    std::mem::forget(server);
}
