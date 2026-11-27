//! Storage backends: where the Explore and Alerts views read event data.
//!
//! A [`Storage`] is a configurable backend, like a source or a sink. It has an
//! id, a type, and settings that the [`Store`](crate::store::Store) saves. It
//! also implements [`StrIEMData`], so the alert and live-search endpoints can
//! read through it. At most one storage is active at a time. With no storage,
//! those endpoints use [`NoData`](crate::data::NoData).
//!
//! The backends:
//! - [`clickhouse::Clickhouse`] reads the `striem_ocsf` table that the
//!   ClickHouse destination writes.
//! - [`ducklake::Ducklake`] reads the per-class tables that duckvector writes,
//!   through the ducklake server's SQL over HTTP.
//! - [`athena::Athena`] is a stub. It saves its settings, but each read
//!   returns `501 Not Implemented`.
//!
//! The routes:
//! - `GET /api/1/storage` returns the active storage, without secrets.
//! - `PUT /api/1/storage/{type}` sets the active storage. If the new storage
//!   has the same type as the old one, an omitted secret (for example, the
//!   password) keeps its old value.
//! - `DELETE /api/1/storage` removes the active storage.

pub mod athena;
pub mod clickhouse;
pub mod ducklake;
mod pinned_tls;

use std::sync::Arc;

use anyhow::Result;
use axum::{
    Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, put},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::ApiState;
use crate::data::StrIEMData;

/// A storage backend for the Explore and Alerts views.
#[tonic::async_trait]
pub(crate) trait Storage: StrIEMData {
    /// Returns the stable id that the API and the store use to find this
    /// storage.
    fn id(&self) -> String;

    /// Returns the type name that the store saves, so the storage can be
    /// rebuilt on load.
    fn typename(&self) -> String;

    /// Returns the display name shown in the UI.
    fn name(&self) -> String {
        self.typename()
    }

    /// Returns the settings that the store saves, which are enough to rebuild
    /// this storage. They can include secrets.
    fn settings(&self) -> Value;

    /// Returns the keys of [`settings`](Self::settings) that hold secrets,
    /// which the API leaves out of its responses.
    fn secret_keys(&self) -> &'static [&'static str] {
        &[]
    }

    /// Returns whether the backend can read data. A stub returns `false`.
    fn implemented(&self) -> bool {
        true
    }

    /// Checks that the backend is reachable. A failure doesn't block saving the
    /// storage; the API returns it to the caller as a warning.
    async fn check(&self) -> Result<()> {
        Ok(())
    }
}

/// Returns the settings for the API: secrets are removed, and `<key>_set` says
/// whether each secret has a value.
fn public_settings(storage: &dyn Storage) -> Value {
    let mut settings = storage.settings();
    if let Some(map) = settings.as_object_mut() {
        for key in storage.secret_keys() {
            let set = map
                .remove(*key)
                .is_some_and(|v| v.as_str().is_none_or(|s| !s.is_empty()) && !v.is_null());
            map.insert(format!("{key}_set"), json!(set));
        }
    }
    settings
}

/// Copies each secret from `old` into `config` when `config` omits it, so a
/// client can change other settings without resending the secret.
fn keep_secrets(config: &mut Value, old: &dyn Storage) {
    let old_settings = old.settings();
    let Some(map) = config.as_object_mut() else {
        return;
    };
    for key in old.secret_keys() {
        let missing = map.get(*key).is_none_or(|v| v.is_null());
        if missing && let Some(value) = old_settings.get(*key) {
            map.insert((*key).to_string(), value.clone());
        }
    }
}

/// The storage types that the API knows.
#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum StorageType {
    Clickhouse,
    Ducklake,
    Athena,
}

impl StorageType {
    fn as_str(self) -> &'static str {
        match self {
            StorageType::Clickhouse => "clickhouse",
            StorageType::Ducklake => "ducklake",
            StorageType::Athena => "athena",
        }
    }
}

/// A saved storage: `(type, id, settings)`.
pub type ExistingStorage = (String, String, Value);

impl TryInto<Box<dyn Storage>> for ExistingStorage {
    type Error = anyhow::Error;
    fn try_into(self) -> Result<Box<dyn Storage>, Self::Error> {
        let (kind, id, config) = self;
        Ok(match kind.as_str() {
            "clickhouse" => Box::new(clickhouse::Clickhouse::new(
                id,
                serde_json::from_value(config)?,
            )?),
            "ducklake" => Box::new(ducklake::Ducklake::new(
                id,
                serde_json::from_value(config)?,
            )?),
            "athena" => Box::new(athena::Athena {
                id,
                settings: serde_json::from_value(config)?,
            }),
            _ => anyhow::bail!("unsupported storage type: {kind}"),
        })
    }
}

/// Builds the JSON that the API returns for a storage.
fn describe(storage: &dyn Storage) -> Value {
    json!({
        "configured": true,
        "id": storage.id(),
        "storagetype": storage.typename(),
        "name": storage.name(),
        "implemented": storage.implemented(),
        "config": public_settings(storage),
    })
}

async fn get_storage(State(state): State<ApiState>) -> axum::Json<Value> {
    let storage = state.storage.read().await;
    axum::Json(match storage.as_deref() {
        Some(storage) => describe(storage),
        None => json!({ "configured": false }),
    })
}

async fn set_storage(
    State(state): State<ApiState>,
    Path(storagetype): Path<StorageType>,
    axum::extract::Json(mut config): axum::extract::Json<Value>,
) -> Result<axum::Json<Value>, (StatusCode, String)> {
    let current = state.storage.read().await.clone();
    if let Some(old) = current.as_deref()
        && old.typename() == storagetype.as_str()
    {
        keep_secrets(&mut config, old);
    }

    let id = uuid::Uuid::now_v7().to_string();
    let storage: Box<dyn Storage> = (storagetype.as_str().to_string(), id, config)
        .try_into()
        .map_err(|e: anyhow::Error| (StatusCode::BAD_REQUEST, e.to_string()))?;

    // Save the storage even if the backend isn't reachable yet, and return the
    // problem as a warning.
    let warning = storage.check().await.err().map(|e| e.to_string());
    if let Some(warning) = &warning {
        log::warn!(
            "storage {} saved, but its check failed: {warning}",
            storage.typename()
        );
    }

    state
        .store
        .set_storage(Some(storage.as_ref()))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let storage: Arc<dyn Storage> = Arc::from(storage);
    let mut response = describe(storage.as_ref());
    if let Some(warning) = warning {
        response["warning"] = json!(warning);
    }
    *state.storage.write().await = Some(storage);
    Ok(axum::Json(response))
}

async fn delete_storage(
    State(state): State<ApiState>,
) -> Result<axum::Json<()>, (StatusCode, String)> {
    state
        .store
        .set_storage(None)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    *state.storage.write().await = None;
    Ok(axum::Json(()))
}

pub fn create_router() -> Router<ApiState> {
    Router::new()
        .route("/", get(get_storage).delete(delete_storage))
        .route("/{storagetype}", put(set_storage))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn storage(kind: &str, config: Value) -> Box<dyn Storage> {
        (kind.to_string(), "s1".to_string(), config)
            .try_into()
            .unwrap()
    }

    #[test]
    fn saved_storage_rebuilds_with_its_settings() {
        let ch = storage(
            "clickhouse",
            json!({ "endpoint": "http://ch:8123", "database": "db", "user": "u", "password": "p" }),
        );
        assert_eq!(ch.typename(), "clickhouse");
        assert!(ch.implemented());
        assert_eq!(ch.settings()["password"], "p");

        let athena = storage(
            "athena",
            json!({ "region": "us-east-1", "database": "ocsf" }),
        );
        assert_eq!(athena.typename(), "athena");
        assert!(!athena.implemented());

        let unknown: Result<Box<dyn Storage>, _> =
            ("nope".to_string(), "x".to_string(), json!({})).try_into();
        assert!(unknown.is_err());
    }

    #[test]
    fn the_api_view_hides_secrets() {
        let ch = storage(
            "clickhouse",
            json!({ "endpoint": "http://ch:8123", "user": "u", "password": "p" }),
        );
        let view = describe(ch.as_ref());
        assert!(view["config"].get("password").is_none());
        assert_eq!(view["config"]["password_set"], true);
        assert_eq!(view["config"]["user"], "u");

        let no_password = storage("clickhouse", json!({ "endpoint": "http://ch:8123" }));
        assert_eq!(
            describe(no_password.as_ref())["config"]["password_set"],
            false
        );
    }

    #[test]
    fn an_omitted_secret_keeps_its_old_value() {
        let old = storage(
            "clickhouse",
            json!({ "endpoint": "http://old:8123", "password": "secret" }),
        );

        let mut config = json!({ "endpoint": "http://new:8123" });
        keep_secrets(&mut config, old.as_ref());
        assert_eq!(config["password"], "secret");
        assert_eq!(config["endpoint"], "http://new:8123");

        // A secret in the request replaces the saved one.
        let mut config = json!({ "endpoint": "http://new:8123", "password": "other" });
        keep_secrets(&mut config, old.as_ref());
        assert_eq!(config["password"], "other");
    }
}
