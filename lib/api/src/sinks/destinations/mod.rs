//! Destination sinks. They keep the normalized OCSF event stream: in StrIEM's
//! own Local Files (parquet) or ClickHouse destinations, or in any catalog sink,
//! usually through a product (an S3 archive, Splunk, ...). These sinks have the
//! same resource shape as the `sources` (list / get / delete / add-by-type).

pub mod clickhouse;
pub mod local_file;

use axum::{
    Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use serde_json::{Value, json};

use crate::ApiState;
use crate::sinks::{Sink, SinkCategory};

const CATEGORY: SinkCategory = SinkCategory::Destination;

/// StrIEM's own destinations: type name and title. Any other type is a
/// catalog sink.
const BUILTIN: &[(&str, &str)] = &[
    ("local_file", "Local Files (parquet)"),
    ("clickhouse", "ClickHouse"),
];

async fn list(State(state): State<ApiState>) -> axum::Json<Vec<Value>> {
    crate::sinks::list_by_category(&state, CATEGORY).await
}

async fn get_one(
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<axum::Json<Value>, (StatusCode, String)> {
    crate::sinks::get(&state, CATEGORY, &id).await
}

async fn delete_one(
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<axum::Json<()>, (StatusCode, String)> {
    crate::sinks::delete(&state, CATEGORY, &id).await
}

async fn get_catalog() -> impl axum::response::IntoResponse {
    static BODY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let body = BODY.get_or_init(|| crate::sinks::catalog_body(CATEGORY, BUILTIN));
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        body.as_str(),
    )
}

async fn add(
    State(state): State<ApiState>,
    Path(kind): Path<String>,
    axum::extract::Json(config): axum::extract::Json<Value>,
) -> Result<axum::Json<Value>, (axum::http::StatusCode, String)> {
    let id = uuid::Uuid::now_v7().to_string();
    let bad = |e: serde_json::Error| (StatusCode::BAD_REQUEST, e.to_string());

    // A setup warning that is not fatal (for example, ClickHouse table
    // creation). The handler gives this warning to the caller. The warning does
    // not prevent the save of the destination.
    let mut warning: Option<String> = None;

    let sink: Box<dyn Sink> = match kind.as_str() {
        "local_file" => Box::new(local_file::LocalFile {
            id,
            settings: serde_json::from_value(config).map_err(bad)?,
        }),
        "clickhouse" => {
            let sink = clickhouse::Clickhouse {
                id,
                settings: serde_json::from_value(config).map_err(bad)?,
            };
            // Try to make the destination table over HTTP. If ClickHouse is not
            // available, do not prevent the save of the destination. Give a
            // warning in place of an error, so the service can still save the
            // sink.
            if let Err(e) = sink.create_tables().await {
                log::warn!(
                    "ClickHouse table creation failed (destination still saved): {}",
                    e
                );
                warning = Some(e.to_string());
            }
            Box::new(sink)
        }
        _ => crate::sinks::build_generic(CATEGORY, kind, id, config)?,
    };

    let sinktype = sink.typename();
    // The Local Files destination owns the parquet path that the query engine
    // reads. Thus copy this path into the storage configuration (the same as the
    // old /destination endpoint).
    if let Some(path) = local_file::storage_path(sink.as_ref()) {
        let _ = state.sys.send(striem_common::SysMessage::Update(Box::new(
            json!({ "storage": { "path": path } })
                .as_object()
                .cloned()
                .unwrap_or_default(),
        )));
    }

    let id = crate::sinks::add(&state, sink).await?;
    let mut response = json!({ "id": id, "sinktype": sinktype });
    if let Some(warning) = warning {
        response["warning"] = json!(warning);
    }
    Ok(axum::Json(response))
}

pub fn create_router() -> Router<ApiState> {
    Router::new()
        .route("/", get(list))
        .route("/catalog", get(get_catalog))
        .route("/{id}", get(get_one).delete(delete_one).post(add))
}
