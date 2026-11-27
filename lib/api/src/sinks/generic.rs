//! A sink for any Vector sink type in the [catalog](super::catalog).
//!
//! A destination of this kind reads the OCSF event stream and a notification
//! reads the alerts, like the built-in sinks. An optional VRL step formats each
//! event first (a Slack message from an alert, for example). Its pipeline is
//! `[sink-pre-<name>_<id> ->] sink-<name>_<id>`, where the name is the
//! [product](super::products) when the sink is for one, else the sink type.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::{ALERTS_INPUT, OCSF_INPUT, Sink, SinkCategory, catalog, products};
use crate::graph::{Pipeline, RenderCtx, Transform, component};
use crate::sources::products::apply_preset;

/// The settings saved for a generic sink.
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct GenericConfig {
    /// The display name shown in the UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The stream that the sink reads. The route that adds the sink sets it.
    #[serde(default)]
    pub category: SinkCategory,
    /// The [product](products) that the events go to, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// The product delivery that this sink uses, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<String>,
    /// Values for the `{{name}}` placeholders in the VRL.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
    /// VRL that formats each event before the sink. If it's empty, events reach
    /// the sink unchanged.
    #[serde(default)]
    pub vrl: String,
    /// The options of the Vector sink, without `type` and `inputs`.
    #[serde(default)]
    pub options: Map<String, Value>,
}

/// Fills in a new sink from the product it names:
/// - sets the delivery's preset options, overriding the request's values;
/// - copies the delivery's VRL and the params' defaults when the request
///   leaves them empty.
pub(crate) fn apply_product(kind: &str, config: &mut GenericConfig) -> Result<()> {
    let Some(product_id) = config.product.clone() else {
        return Ok(());
    };
    let (product, delivery) = products::resolve(
        config.category,
        kind,
        &product_id,
        config.delivery.as_deref(),
    )?;
    config.delivery = Some(delivery.id.clone());
    apply_preset(&mut config.options, &delivery.preset);
    if config.vrl.trim().is_empty() {
        config.vrl = product.vrl_for(delivery).unwrap_or_default().to_string();
    }
    for param in &delivery.params {
        let value = config.params.get(&param.name).filter(|v| !v.is_empty());
        match (value, &param.default) {
            (Some(_), _) => {}
            (None, Some(default)) => {
                config.params.insert(param.name.clone(), default.clone());
            }
            (None, None) if param.required => bail!("{} is required", param.name),
            (None, None) => {
                config.params.insert(param.name.clone(), String::new());
            }
        }
    }
    Ok(())
}

/// Rebuilds a saved sink from before its type was a product (see
/// [`products::LEGACY`]): the old S3, Slack, Email and Webhook sinks, which
/// saved a flat object of their own settings. Returns the catalog sink type and
/// the config to build, or `None` if the record is not a legacy one.
///
/// The product id is the old type name, so the component ids do not change.
pub(crate) fn migrate(kind: &str, config: &Value) -> Option<(String, Value)> {
    let (_, product_id, delivery_id) = products::LEGACY.iter().find(|(l, ..)| *l == kind)?;
    let flat = config.as_object()?;
    // A generic sink of the same type name (`aws_s3`) is not a legacy one.
    if flat.contains_key("options") {
        return None;
    }
    let product = products::product(product_id)?;
    let delivery = product.deliveries.iter().find(|d| d.id == *delivery_id)?;
    let text = |key: &str| {
        flat.get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let bearer = |token: Option<String>| token.map(|t| json!({ "strategy": "bearer", "token": t }));

    let mut options = Map::new();
    let mut params = BTreeMap::new();
    let mut put = |key: &str, value: Option<Value>| {
        if let Some(value) = value {
            options.insert(key.to_string(), value);
        }
    };
    let name = match kind {
        "aws_s3" => {
            put("bucket", text("bucket").map(Value::from));
            put("region", text("region").map(Value::from));
            put("key_prefix", text("key_prefix").map(Value::from));
            if let (Some(id), Some(secret)) = (text("access_key_id"), text("secret_access_key")) {
                put(
                    "auth",
                    Some(json!({ "access_key_id": id, "secret_access_key": secret })),
                );
            }
            format!("AWS S3 ({})", text("bucket").unwrap_or_default())
        }
        "slack" => {
            put("auth", bearer(text("token")));
            params.insert("channel".to_string(), text("channel").unwrap_or_default());
            format!("Slack ({})", text("channel").unwrap_or_default())
        }
        "email" => {
            put("uri", text("endpoint").map(Value::from));
            put("auth", bearer(text("token")));
            for key in ["to", "from", "subject"] {
                if let Some(v) = text(key) {
                    params.insert(key.to_string(), v);
                }
            }
            format!("Email ({})", text("to").unwrap_or_default())
        }
        "webhook" => {
            put("uri", text("url").map(Value::from));
            put("auth", bearer(text("token")));
            format!("Webhook ({})", text("url").unwrap_or_default())
        }
        _ => return None,
    };
    apply_preset(&mut options, &delivery.preset);
    let category = product.category().unwrap_or_default();
    let mut config = GenericConfig {
        name: Some(name),
        category,
        product: Some(product_id.to_string()),
        delivery: Some(delivery.id.clone()),
        params,
        vrl: String::new(),
        options,
    };
    // Fill in the VRL and the default subject. Ignore the result: a legacy
    // record missing a required value fails in `GenericSink::new`, with a
    // clear error.
    let _ = apply_product(&delivery.transport, &mut config);
    Some((
        delivery.transport.clone(),
        serde_json::to_value(config).unwrap_or_default(),
    ))
}

pub struct GenericSink {
    id: String,
    kind: String,
    config: GenericConfig,
}

impl GenericSink {
    /// Makes the sink. The options must be valid for the Vector sink type
    /// `kind` (see [`catalog::validate`]), and the VRL must have a value for
    /// each `{{name}}` it uses.
    pub fn new(kind: String, id: String, config: GenericConfig) -> Result<Self> {
        if let Err(errors) = catalog::validate(&kind, &config.options) {
            bail!("invalid {kind} options: {}", errors.join("; "));
        }
        products::render_vrl(&config.vrl, &config.params)?;
        if let Some(product) = config.product.as_deref() {
            products::resolve(config.category, &kind, product, config.delivery.as_deref())?;
        }
        Ok(Self { id, kind, config })
    }

    fn input(&self) -> &'static str {
        match self.config.category {
            SinkCategory::Destination => OCSF_INPUT,
            SinkCategory::Notification => ALERTS_INPUT,
        }
    }
}

impl Sink for GenericSink {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn category(&self) -> SinkCategory {
        self.config.category
    }

    fn typename(&self) -> String {
        self.kind.clone()
    }

    /// The product, when the sink is for one (`sink-slack_<id>`).
    fn component_type(&self) -> String {
        self.config
            .product
            .clone()
            .unwrap_or_else(|| self.kind.clone())
    }

    fn product(&self) -> Option<String> {
        self.config.product.clone()
    }

    fn delivery(&self) -> Option<String> {
        self.config.delivery.clone()
    }

    fn name(&self) -> String {
        self.config
            .name
            .clone()
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| {
                let product = self.config.product.as_deref().and_then(products::product);
                let title = match product {
                    Some(p) => p.title.as_str(),
                    None => {
                        catalog::spec(&self.kind).map_or(self.kind.as_str(), |s| s.title.as_str())
                    }
                };
                format!("{title} ({})", self.id)
            })
    }

    fn settings(&self) -> Value {
        serde_json::to_value(&self.config).unwrap_or_default()
    }

    fn public_settings(&self) -> Value {
        let mut config = self.config.clone();
        config.options = catalog::redact(&self.kind, &config.options);
        serde_json::to_value(config).unwrap_or_default()
    }

    fn pipeline(&self, _ctx: &RenderCtx) -> Result<Pipeline> {
        let name = self.component_type();
        let sink_id = format!("sink-{name}_{}", self.id);
        let mut pipeline = Pipeline::default();
        let mut input = self.input().to_string();

        let vrl = products::render_vrl(&self.config.vrl, &self.config.params)?;
        if !vrl.trim().is_empty() {
            let pre_id = format!("sink-pre-{name}_{}", self.id);
            pipeline.transforms.insert(
                pre_id.clone(),
                Transform::remap(vrl).with_inputs([input.as_str()]),
            );
            input = pre_id;
        }

        let mut body = crate::catalog::vector_config(&self.kind, &self.config.options);
        body["inputs"] = json!([input]);
        pipeline.sinks.insert(sink_id, component(body)?);
        Ok(pipeline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(kind: &str, category: SinkCategory, config: Value) -> Result<GenericSink> {
        let mut config: GenericConfig = serde_json::from_value(config).unwrap();
        config.category = category;
        apply_product(kind, &mut config)?;
        GenericSink::new(kind.into(), "s1".into(), config)
    }

    #[test]
    fn a_raw_catalog_sink_reads_its_categorys_stream() {
        let sink = build(
            "kafka",
            SinkCategory::Destination,
            json!({ "options": {
                "bootstrap_servers": "k:9092",
                "topic": "ocsf",
                "encoding": { "codec": "json" }
            } }),
        )
        .unwrap();
        assert_eq!(sink.name(), "Kafka (s1)");
        let p = sink.pipeline(&RenderCtx::default()).unwrap();
        assert!(p.transforms.is_empty());
        let rendered = toml::to_string(&p.sinks["sink-kafka_s1"]).unwrap();
        assert!(rendered.contains("type = \"kafka\""), "{rendered}");
        assert!(
            rendered.contains(&format!("inputs = [\"{OCSF_INPUT}\"]")),
            "{rendered}"
        );

        let err = build("kafka", SinkCategory::Destination, json!({ "options": {} }))
            .err()
            .unwrap();
        assert!(err.to_string().contains("bootstrap_servers"), "{err}");
    }

    #[test]
    fn a_ducklake_destination_sends_the_ocsf_stream_to_duckvector() {
        let sink = build(
            "vector",
            SinkCategory::Destination,
            json!({
                "product": "ducklake",
                "delivery": "duckvector",
                "options": { "address": "duckvector:9200" }
            }),
        )
        .unwrap();
        let p = sink.pipeline(&RenderCtx::default()).unwrap();
        // No format step: duckvector takes the OCSF events as they are.
        assert!(p.transforms.is_empty());
        let rendered = toml::to_string(&p.sinks["sink-ducklake_s1"]).unwrap();
        assert!(rendered.contains("type = \"vector\""), "{rendered}");
        assert!(rendered.contains("address = \"duckvector:9200\""), "{rendered}");
        assert!(rendered.contains("compression = true"), "{rendered}");
        assert!(
            rendered.contains(&format!("inputs = [\"{OCSF_INPUT}\"]")),
            "{rendered}"
        );
    }

    #[test]
    fn a_product_sink_gets_its_preset_vrl_and_params() {
        let sink = build(
            "http",
            SinkCategory::Notification,
            json!({
                "product": "slack",
                "delivery": "bot",
                "params": { "channel": "#soc" },
                "options": { "auth": { "token": "xoxb-1" } }
            }),
        )
        .unwrap();
        let p = sink.pipeline(&RenderCtx::default()).unwrap();
        let pre = &p.transforms["sink-pre-slack_s1"];
        assert_eq!(pre.inputs, vec![ALERTS_INPUT]);
        let vrl = pre.source.as_deref().unwrap();
        assert!(vrl.contains(r##""channel": "#soc""##), "{vrl}");
        let rendered = toml::to_string(&p.sinks["sink-slack_s1"]).unwrap();
        assert!(rendered.contains("chat.postMessage"), "{rendered}");
        assert!(
            rendered.contains("inputs = [\"sink-pre-slack_s1\"]"),
            "{rendered}"
        );
        assert!(rendered.contains("max_events = 1"), "{rendered}");

        // The API never returns the token.
        let public = sink.public_settings();
        assert_eq!(public["options"]["auth"]["token"], crate::catalog::REDACTED);
        assert_eq!(public["params"]["channel"], "#soc");

        // A required param.
        let err = build(
            "http",
            SinkCategory::Notification,
            json!({ "product": "slack", "delivery": "bot", "options": { "auth": { "token": "t" } } }),
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("channel"), "{err}");

        // A notification product is not a destination.
        let err = build(
            "http",
            SinkCategory::Destination,
            json!({ "product": "webhook", "options": { "uri": "https://x" } }),
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("notification"), "{err}");
    }

    #[test]
    fn legacy_records_become_product_sinks_with_the_same_ids() {
        let cases = [
            (
                "slack",
                json!({ "token": "t", "channel": "#c" }),
                "sink-slack_s1",
                "Slack (#c)",
            ),
            (
                "webhook",
                json!({ "url": "https://hook.example/x", "token": "t" }),
                "sink-webhook_s1",
                "Webhook (https://hook.example/x)",
            ),
            (
                "email",
                json!({ "endpoint": "https://mail.example/send", "to": "a@b.c", "from": "s@t.u" }),
                "sink-email_s1",
                "Email (a@b.c)",
            ),
            (
                "aws_s3",
                json!({ "bucket": "b", "region": "us-east-1", "key_prefix": "",
                        "access_key_id": "AK", "secret_access_key": "SK" }),
                "sink-aws_s3_s1",
                "AWS S3 (b)",
            ),
        ];
        for (kind, flat, sink_id, name) in cases {
            let (transport, config) = migrate(kind, &flat).unwrap_or_else(|| panic!("{kind}"));
            let config: GenericConfig = serde_json::from_value(config).unwrap();
            let sink = GenericSink::new(transport, "s1".into(), config)
                .unwrap_or_else(|e| panic!("{kind}: {e}"));
            assert_eq!(sink.name(), name);
            let p = sink.pipeline(&RenderCtx::default()).unwrap();
            assert!(
                p.sinks.contains_key(sink_id),
                "{kind}: {:?}",
                p.sinks.keys()
            );
        }

        // The email subject gets its old default.
        let (_, config) = migrate(
            "email",
            &json!({ "endpoint": "https://m", "to": "a@b.c", "from": "s@t.u" }),
        )
        .unwrap();
        assert_eq!(config["params"]["subject"], "StrIEM Alert");

        // S3 keys move under auth; an empty prefix is left out.
        let (_, config) = migrate(
            "aws_s3",
            &json!({ "bucket": "b", "region": "r", "key_prefix": "",
                     "access_key_id": "AK", "secret_access_key": "SK" }),
        )
        .unwrap();
        assert_eq!(config["options"]["auth"]["access_key_id"], "AK");
        assert!(config["options"].get("key_prefix").is_none());
        assert_eq!(config["category"], "destination");

        // A generic aws_s3 sink is not migrated.
        assert!(migrate("aws_s3", &json!({ "options": {} })).is_none());
    }
}
