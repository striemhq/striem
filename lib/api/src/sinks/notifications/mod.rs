//! Notification sinks. They send detection findings (the `alerts` stream) to
//! any catalog sink, usually through a product (Slack, Teams, Email, a
//! Webhook, ...). They have the same resource shape as the destinations.

use axum::{
    Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use serde_json::{Value, json};

use crate::ApiState;
use crate::sinks::SinkCategory;

const CATEGORY: SinkCategory = SinkCategory::Notification;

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

/// Adds a notification of the catalog sink type in the path. A body with a
/// `product` gets that product's presets and payload format.
async fn add(
    State(state): State<ApiState>,
    Path(kind): Path<String>,
    axum::extract::Json(body): axum::extract::Json<Value>,
) -> Result<axum::Json<Value>, (StatusCode, String)> {
    let id = uuid::Uuid::now_v7().to_string();
    let sink = crate::sinks::build_generic(CATEGORY, kind, id, body)?;
    let sinktype = sink.typename();
    let id = crate::sinks::add(&state, sink).await?;
    Ok(axum::Json(json!({ "id": id, "sinktype": sinktype })))
}

async fn get_catalog() -> impl axum::response::IntoResponse {
    static BODY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let body = BODY.get_or_init(|| crate::sinks::catalog_body(CATEGORY, &[]));
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        body.as_str(),
    )
}

pub fn create_router() -> Router<ApiState> {
    Router::new()
        .route("/", get(list))
        .route("/catalog", get(get_catalog))
        .route("/{id}", get(get_one).delete(delete_one).post(add))
}
