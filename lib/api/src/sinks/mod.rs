//! Vector output sinks, in two categories: a **destination** stores the OCSF
//! event stream, and a **notification** sends the `alerts` stream to people.
//! Both implement [`Sink`], are saved in the `sinks` table, and report their
//! category as a [`SinkCategory`].
//!
//! As with sources, a sink is either one of StrIEM's own (the Local Files and
//! ClickHouse destinations) or a [generic](generic) sink of any Vector sink
//! type in the [catalog](catalog), optionally for a [product](products)
//! (Slack, Splunk, an S3 archive, ...).

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ApiState;
use crate::graph::{Pipeline, RenderCtx};

pub(crate) mod catalog;
pub mod destinations;
pub(crate) mod generic;
pub mod notifications;
pub(crate) mod products;

/// The Vector component that destinations read from: the stream of every
/// normalized OCSF event.
pub const OCSF_INPUT: &str = "final-ocsf";
/// The Vector component that notifications read from: the detection findings
/// (class 2004) in [`OCSF_INPUT`]. `vector::add_alerts` creates it as a filter
/// on that stream.
pub const ALERTS_INPUT: &str = "alerts";

/// The type of a sink. This sets the UI section, the route namespace, and the
/// stream that the sink reads.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkCategory {
    /// Stores the full OCSF event stream.
    #[default]
    Destination,
    /// Sends alerts.
    Notification,
}

impl SinkCategory {
    pub fn name(self) -> &'static str {
        match self {
            SinkCategory::Destination => "destination",
            SinkCategory::Notification => "notification",
        }
    }
}

#[derive(Serialize, Default, Clone)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)] // Mirrors Vector's enum; StrIEM uses only some variants.
pub enum Codec {
    #[default]
    Json,
    Text,
}

#[derive(Serialize, Clone, Default)]
pub struct Encoding {
    #[serde(default)]
    pub codec: Codec,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub only_fields: Option<Vec<String>>,
}

/// Sets how Vector's Parquet encoder handles an event field that isn't in the
/// schema. The default, `auto_infer`, builds the schema from each batch and
/// needs no `schema_file`, which suits the mixed OCSF stream.
#[derive(Serialize, Clone, Default)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)] // Mirrors Vector's enum; StrIEM uses only some variants.
pub enum ParquetSchemaMode {
    Relaxed,
    Strict,
    #[default]
    AutoInfer,
}

/// The batch (columnar) encoder for file destinations. This is Vector's
/// `batch_encoding`.
#[derive(Serialize, Clone)]
#[serde(tag = "codec", rename_all = "snake_case")]
pub enum BatchEncoding {
    /// Apache Parquet columnar encoding.
    Parquet {
        schema_mode: ParquetSchemaMode,
        #[serde(skip_serializing_if = "Option::is_none")]
        schema_file: Option<String>,
    },
}

/// The batch behavior. It applies when you set a columnar `batch_encoding`.
#[derive(Serialize, Clone)]
pub struct FileBatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_events: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

#[derive(Serialize, Clone)]
pub struct BasicAuth {
    pub user: String,
    pub password: String,
    pub strategy: Option<String>,
}

/// The body of one of StrIEM's own sinks. `tag = "type"` writes the name of the
/// Vector sink type. Generic sinks build their body from the catalog.
#[derive(Serialize, Clone)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SinkType {
    /// The local file sink (the Local Files / parquet destination).
    ///
    /// Vector's config schema requires `encoding`, but Vector ignores it once
    /// `batch_encoding` is set and writes each batch as a Parquet file.
    File {
        path: String,
        encoding: Encoding,
        inputs: Vec<String>,
        batch_encoding: BatchEncoding,
        #[serde(skip_serializing_if = "Option::is_none")]
        batch: Option<FileBatch>,
    },
    /// The Clickhouse destination.
    Clickhouse {
        endpoint: String,
        database: String,
        table: String,
        inputs: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        auth: Option<BasicAuth>,
    },
}

pub trait Sink: Send + Sync {
    /// Returns the stable id that the API and the store use to find this sink.
    fn id(&self) -> String;

    /// Returns whether this sink is a destination or a notification.
    fn category(&self) -> SinkCategory;

    /// Returns the type name that the store saves, so the sink can be rebuilt
    /// on load: a built-in type (`file`, `clickhouse`) or a catalog sink type.
    fn typename(&self) -> String;

    /// Returns the name used in component ids (`sink-<name>_<id>`): the
    /// product, if the sink has one, else the type name.
    fn component_type(&self) -> String {
        self.typename()
    }

    /// Returns the [product](products) that the sink is for, if any.
    fn product(&self) -> Option<String> {
        None
    }

    /// Returns the product delivery that this sink uses, if any.
    fn delivery(&self) -> Option<String> {
        None
    }

    /// Returns the display name shown in the UI.
    fn name(&self) -> String {
        self.typename()
    }

    /// Returns the settings that the store saves, which are enough to rebuild
    /// this sink.
    fn settings(&self) -> Value;

    /// Returns the settings for the API, with each secret replaced by
    /// [`REDACTED`](crate::catalog::REDACTED).
    fn public_settings(&self) -> Value {
        self.settings()
    }

    /// Builds the Vector components that this sink adds to the config.
    fn pipeline(&self, ctx: &RenderCtx) -> anyhow::Result<Pipeline>;
}

pub type ExistingSink = (String, String, Value);

impl TryInto<Box<dyn Sink>> for ExistingSink {
    type Error = anyhow::Error;
    fn try_into(self) -> Result<Box<dyn Sink>, Self::Error> {
        let (sinktype, id, config) = self;
        Ok(match sinktype.as_str() {
            "file" => Box::new(destinations::local_file::LocalFile {
                id,
                settings: serde_json::from_value(config)?,
            }),
            "clickhouse" => Box::new(destinations::clickhouse::Clickhouse {
                id,
                settings: serde_json::from_value(config)?,
            }),
            _ => {
                let (kind, config) =
                    generic::migrate(&sinktype, &config).unwrap_or((sinktype, config));
                if catalog::spec(&kind).is_none() {
                    anyhow::bail!("Unsupported sink type: {kind}");
                }
                Box::new(generic::GenericSink::new(
                    kind,
                    id,
                    serde_json::from_value(config)?,
                )?)
            }
        })
    }
}

/// Builds the JSON that the API returns for a sink.
fn describe(sink: &dyn Sink) -> Value {
    json!({
        "id": sink.id(),
        "sinktype": sink.typename(),
        "name": sink.name(),
        "product": sink.product(),
        "delivery": sink.delivery(),
        "config": sink.public_settings(),
    })
}

/// Lists the saved sinks in `category`. The destination and notification
/// routes share this handler.
pub(crate) async fn list_by_category(
    state: &ApiState,
    category: SinkCategory,
) -> axum::Json<Vec<Value>> {
    let sinks = state.sinks.read().await;
    axum::Json(
        sinks
            .iter()
            .filter(|s| s.category() == category)
            .map(|s| describe(s.as_ref()))
            .collect(),
    )
}

/// Returns the sink with `id`, or 404 if it isn't in `category`. Both sink
/// routes share this handler.
pub(crate) async fn get(
    state: &ApiState,
    category: SinkCategory,
    id: &str,
) -> Result<axum::Json<Value>, (StatusCode, String)> {
    let sinks = state.sinks.read().await;
    sinks
        .iter()
        .find(|s| s.id() == id && s.category() == category)
        .map(|s| axum::Json(describe(s.as_ref())))
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("{} with id {id} not found", category.name()),
            )
        })
}

/// Deletes the sink with `id` from `category`. Both sink routes share this
/// handler.
pub(crate) async fn delete(
    state: &ApiState,
    category: SinkCategory,
    id: &str,
) -> Result<axum::Json<()>, (StatusCode, String)> {
    let mut sinks = state.sinks.write().await;
    let index = sinks
        .iter()
        .position(|s| s.id() == id && s.category() == category)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("Sink with id {} not found", id),
            )
        })?;

    state
        .store
        .remove_sink(id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    sinks.remove(index);
    Ok(axum::Json(()))
}

/// Builds a generic sink in `category` from a request for the catalog sink
/// type `kind`. A request for an old type (`slack`, a flat `aws_s3` body) is
/// migrated first, so old clients keep working.
pub(crate) fn build_generic(
    category: SinkCategory,
    kind: String,
    id: String,
    body: Value,
) -> Result<Box<dyn Sink>, (StatusCode, String)> {
    let bad = |e: String| (StatusCode::BAD_REQUEST, e);
    let (kind, body) = generic::migrate(&kind, &body).unwrap_or((kind, body));
    if catalog::spec(&kind).is_none() {
        return Err((StatusCode::NOT_FOUND, format!("unknown sink type '{kind}'")));
    }
    let mut config: generic::GenericConfig =
        serde_json::from_value(body).map_err(|e| bad(e.to_string()))?;
    config.category = category;
    generic::apply_product(&kind, &mut config).map_err(|e| bad(e.to_string()))?;
    let sink = generic::GenericSink::new(kind, id, config).map_err(|e| bad(e.to_string()))?;
    Ok(Box::new(sink))
}

/// Saves a new sink, adds it to the running state, and returns its id. Both
/// sink routes share this handler.
pub(crate) async fn add(
    state: &ApiState,
    sink: Box<dyn Sink>,
) -> Result<String, (StatusCode, String)> {
    let id = sink.id();
    state
        .store
        .add_sink(sink.as_ref())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    state.sinks.write().await.push(sink);
    Ok(id)
}

/// Builds the sink catalog that the UI reads for `category`: its products and
/// the built-in types (`builtin` maps a type name to its title).
pub(crate) fn catalog_body(category: SinkCategory, builtin: &[(&str, &str)]) -> String {
    let mut body: Value = serde_json::from_str(catalog::catalog_json()).unwrap_or_default();
    let products = products::json(category);
    body["products"] = products["products"].clone();
    body["categories"] = products["categories"].clone();
    body["builtin"] = builtin
        .iter()
        .map(|(k, t)| (k.to_string(), Value::from(*t)))
        .collect::<serde_json::Map<_, _>>()
        .into();
    body.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{RenderCtx, VectorConfig};
    use serde_json::json;

    fn sink(kind: &str, id: &str, config: serde_json::Value) -> Box<dyn Sink> {
        (kind.to_string(), id.to_string(), config)
            .try_into()
            .unwrap()
    }

    #[test]
    fn destinations_archive_the_ocsf_stream_and_round_trip() {
        let cases = [
            sink("file", "d1", json!({ "path": "/data/storage" })),
            sink(
                "aws_s3",
                "d2",
                json!({ "bucket": "b", "region": "us-east-1" }),
            ),
            sink("clickhouse", "d3", json!({ "endpoint": "http://ch:8123" })),
        ];

        let reads = |c: &toml::Value, input: &str| {
            c.get("inputs")
                .and_then(|v| v.as_array())
                .is_some_and(|a| a.iter().any(|i| i.as_str() == Some(input)))
        };

        let mut cfg = VectorConfig::default();
        for s in &cases {
            assert!(matches!(s.category(), SinkCategory::Destination));
            let pipeline = s.pipeline(&RenderCtx::default()).unwrap();

            // Every destination must read the OCSF stream, directly or
            // through a transform in front of it. (Local Files fans out to
            // many sinks; ClickHouse adds a remap first.)
            assert!(!pipeline.sinks.is_empty());
            assert!(
                pipeline
                    .transforms
                    .values()
                    .any(|t| t.inputs.iter().any(|i| i == OCSF_INPUT))
                    || pipeline.sinks.values().any(|c| reads(c, OCSF_INPUT)),
                "{} reads the OCSF stream",
                s.typename()
            );

            cfg.merge(pipeline);
        }

        // The rendered config survives a TOML round trip unchanged.
        let rendered = toml::to_string(&cfg).unwrap();
        toml::from_str::<toml::Value>(&rendered).unwrap();
    }

    #[test]
    fn clickhouse_prepends_event_id_remap() {
        // The minimal settings: no database (the default is `default`), no
        // table.
        let s = sink("clickhouse", "d3", json!({ "endpoint": "http://ch:8123" }));
        let p = s.pipeline(&RenderCtx::default()).unwrap();

        // A remap copies the OCSF uid to _event_id. It reads the OCSF stream.
        let remap = p.transforms.get("sink-clickhouse_d3-remap").expect("remap");
        assert_eq!(remap.source.as_deref(), Some("._event_id = .metadata.uid"));
        assert_eq!(remap.inputs, vec![OCSF_INPUT]);

        // The sink reads the remap. It writes to the fixed default.striem_ocsf
        // table.
        let ch = p.sinks.get("sink-clickhouse_d3").expect("clickhouse sink");
        let inputs = ch.get("inputs").unwrap().as_array().unwrap();
        assert_eq!(inputs[0].as_str(), Some("sink-clickhouse_d3-remap"));
        assert_eq!(ch.get("database").and_then(|v| v.as_str()), Some("default"));
        assert_eq!(
            ch.get("table").and_then(|v| v.as_str()),
            Some("striem_ocsf")
        );
    }

    #[test]
    fn local_file_fans_out_one_parquet_sink_per_ocsf_class() {
        // The fan-out is built from the embedded JSON, so this test needs no
        // schema files on disk.
        let s = sink("file", "d1", json!({ "path": "/data/storage" }));
        let p = s.pipeline(&RenderCtx::default()).unwrap();

        // The remap (from remap.vrl) sends events to the exclusive_route.
        let remap = p.transforms.get("sink-file_d1-remap").expect("remap");
        assert_eq!(
            remap.file.as_deref(),
            Some(
                format!(
                    "${{STRIEM_SCHEMA_ROOT}}/parquet/ocsf/v{}/remap.vrl",
                    striem_ocsf::VERSION
                )
                .as_str()
            )
        );
        assert_eq!(remap.inputs, vec![OCSF_INPUT]);

        let route = p.transforms.get("sink-file_d1-route").expect("route");
        assert_eq!(route.inputs, vec!["sink-file_d1-remap"]);
        let routes = route.routes.as_ref().expect("routes");
        assert!(!routes.is_empty());

        // There is one parquet sink for each class. Each sink connects to its
        // route port and uses its own schema file under the schema directory.
        let api = p
            .sinks
            .get("sink-file_d1-api_activity")
            .expect("api_activity sink");
        let inputs = api.get("inputs").unwrap().as_array().unwrap();
        assert_eq!(inputs[0].as_str(), Some("sink-file_d1-route.api_activity"));
        let schema_file = api
            .get("batch_encoding")
            .and_then(|b| b.get("schema_file"))
            .and_then(|v| v.as_str())
            .unwrap();
        assert_eq!(
            schema_file,
            format!(
                "${{STRIEM_SCHEMA_ROOT}}/parquet/ocsf/v{}/application/api_activity.parquet.schema",
                striem_ocsf::VERSION
            )
        );

        // There is one sink for each route.
        assert_eq!(p.sinks.len(), routes.len());

        // The rendered config survives a TOML round trip unchanged.
        let mut cfg = VectorConfig::default();
        cfg.merge(p);
        let rendered = toml::to_string(&cfg).unwrap();
        toml::from_str::<toml::Value>(&rendered).unwrap();
    }

    #[test]
    fn notifications_deliver_alerts() {
        for s in [
            sink("slack", "n1", json!({ "token": "t", "channel": "#c" })),
            sink("webhook", "n2", json!({ "url": "https://hook.example/x" })),
            sink(
                "email",
                "n3",
                json!({ "endpoint": "https://mail.example/send", "to": "a@b.c", "from": "s@t.u" }),
            ),
        ] {
            assert!(matches!(s.category(), SinkCategory::Notification));
            let pipeline = s.pipeline(&RenderCtx::default()).unwrap();
            // The sink or a transform that comes before it reads the alerts
            // stream.
            let reads_alerts = pipeline
                .transforms
                .values()
                .any(|t| t.inputs.iter().any(|i| i == ALERTS_INPUT))
                || pipeline.sinks.values().any(|c| {
                    c.get("inputs")
                        .and_then(|v| v.as_array())
                        .map(|a| a.iter().any(|i| i.as_str() == Some(ALERTS_INPUT)))
                        .unwrap_or(false)
                });
            assert!(
                reads_alerts,
                "{} should read the alerts stream",
                s.typename()
            );
        }
    }

    #[test]
    fn the_api_never_gives_back_a_secret() {
        let ch = sink(
            "clickhouse",
            "d3",
            json!({ "endpoint": "http://ch:8123", "user": "u", "password": "p" }),
        );
        assert_eq!(ch.settings()["password"], "p");
        assert_eq!(
            describe(ch.as_ref())["config"]["password"],
            crate::catalog::REDACTED
        );

        let slack = sink("slack", "n1", json!({ "token": "xoxb", "channel": "#c" }));
        let described = describe(slack.as_ref());
        assert_eq!(described["product"], "slack");
        assert_eq!(described["delivery"], "bot");
        assert_eq!(
            described["config"]["options"]["auth"]["token"],
            crate::catalog::REDACTED
        );
    }

    #[test]
    fn a_request_is_built_as_a_generic_sink() {
        let built = |category, kind: &str, body| {
            build_generic(category, kind.to_string(), "x".into(), body)
        };
        let s = built(
            SinkCategory::Destination,
            "splunk_hec_logs",
            json!({ "product": "splunk",
                    "options": { "endpoint": "https://splunk:8088", "default_token": "t" } }),
        )
        .unwrap();
        assert_eq!(s.component_type(), "splunk");
        assert_eq!(s.typename(), "splunk_hec_logs");

        // An old client's request.
        let s = built(
            SinkCategory::Notification,
            "webhook",
            json!({ "url": "https://hook.example/x" }),
        )
        .unwrap();
        assert_eq!(s.typename(), "http");

        let (status, _) = built(SinkCategory::Destination, "nope", json!({}))
            .err()
            .unwrap();
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, err) = built(
            SinkCategory::Destination,
            "webhook",
            json!({ "url": "https://x" }),
        )
        .err()
        .unwrap();
        assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    }
}
