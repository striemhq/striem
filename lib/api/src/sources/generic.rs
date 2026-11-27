//! A source for any Vector source type in the [catalog](super::catalog).
//!
//! Vector's sources are transports (Kafka, syslog, S3, ...), and a transport
//! says nothing about the shape of its events, so each source of this kind
//! stores its own VRL mapping to OCSF, as the HTTP source does. Its pipeline is the standard
//! one: `source-<name>_<id> -> [pre-<name>_<id> ->] logsource-<name>_<id> ->
//! ocsf-<name>_<id>`, where the name is the product (`aws_cloudtrail`) when
//! the source is for one, else the transport (`kafka`).

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{Logsource, Source, SourceType, catalog, products};
use crate::graph::{Component, RenderCtx, Transform, component};

/// The settings saved for a generic source.
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct GenericConfig {
    /// The display name shown in the UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The Sigma logsource taxonomy: `vendor`, `product`, `service`.
    #[serde(default)]
    pub logsource: BTreeMap<String, String>,
    /// The VRL that maps the source's events to OCSF. A source for a product
    /// with a mapping can leave it out; see [`apply_product`].
    #[serde(default)]
    pub vrl: String,
    /// The options of the Vector source, without `type`.
    #[serde(default)]
    pub options: Map<String, Value>,
    /// The [product](products) that the events come from, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// The product delivery that this source uses, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<String>,
    /// VRL that runs on the raw events before the logsource tag. It comes from
    /// the delivery (for example `. = .Records` for CloudTrail files).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preprocess: Option<String>,
}

/// Fills in a new source from the product it names:
/// - sets the delivery's preset options, overriding the request's values;
/// - sets the delivery's preprocessing;
/// - copies the product's VRL and logsource when the request leaves them empty.
///
/// A client that sends only the product and the basic options still gets a
/// working source.
pub(crate) fn apply_product(kind: &str, config: &mut GenericConfig) -> Result<()> {
    let Some(product_id) = config.product.clone() else {
        return Ok(());
    };
    let (product, delivery) = products::resolve(kind, &product_id, config.delivery.as_deref())?;
    config.delivery = Some(delivery.id.clone());
    products::apply_preset(&mut config.options, &delivery.preset);
    config.preprocess = delivery.pre_vrl.clone();
    if config.vrl.trim().is_empty() {
        config.vrl = product.vrl_for(delivery).unwrap_or_default().to_string();
    }
    if config.logsource.is_empty() {
        config.logsource = product.logsource.clone();
    }
    Ok(())
}

/// Rebuilds a saved source from before its type was a product (see
/// [`products::LEGACY`]): the old dedicated Okta and CloudTrail sources.
/// Returns the catalog source type and the config to build, or `None` if the
/// saved type is not a legacy one.
///
/// Such a source saved only its Vector options, as a flat object with a
/// `type`, and took its VRL from a remap file. Its options move under
/// `options`, with the delivery's preset, and its VRL, logsource and
/// preprocessing come from the product. Its component ids do not change,
/// because the product id is the old type name.
pub(crate) fn migrate(kind: &str, config: Value) -> Option<(String, Value)> {
    let (_, product_id, delivery_id, name_from) = products::LEGACY
        .iter()
        .find(|(legacy, ..)| *legacy == kind)?;
    let product = products::product(product_id)?;
    let delivery = product.deliveries.iter().find(|d| d.id == *delivery_id)?;
    let transport = delivery.transport.clone();
    let Value::Object(mut flat) = config else {
        return Some((transport, config));
    };
    // An Okta source saved after the move to the catalog has the same type
    // name but is already in the new shape, so it needs no migration.
    if flat.contains_key("options") || flat.contains_key("vrl") {
        return Some((transport, Value::Object(flat)));
    }
    flat.remove("type");
    let mut options = match strip_nulls(Value::Object(flat)) {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    let name = name_from
        .split('.')
        .try_fold(&Value::Object(options.clone()), |v, key| v.get(key))
        .and_then(Value::as_str)
        .map(str::to_string);
    products::apply_preset(&mut options, &delivery.preset);
    let config = GenericConfig {
        name,
        logsource: product.logsource.clone(),
        vrl: product.vrl_for(delivery).unwrap_or_default().to_string(),
        options,
        product: Some(product_id.to_string()),
        delivery: Some(delivery.id.clone()),
        preprocess: delivery.pre_vrl.clone(),
    };
    Some((transport, serde_json::to_value(config).unwrap_or_default()))
}

fn strip_nulls(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k, strip_nulls(v)))
                .collect(),
        ),
        other => other,
    }
}

pub struct GenericSource {
    id: String,
    kind: String,
    config: GenericConfig,
}

impl GenericSource {
    /// Makes the source. The options must be valid for the Vector source type
    /// `kind` (see [`catalog::validate`]), and the VRL must not be empty.
    pub fn new(kind: String, id: String, config: GenericConfig) -> Result<Self> {
        if let Err(errors) = catalog::validate(&kind, &config.options) {
            bail!("invalid {kind} options: {}", errors.join("; "));
        }
        if config.vrl.trim().is_empty() {
            bail!("the VRL that maps the events to OCSF is required");
        }
        // The generated config already reads stdin (file descriptor 0) with its
        // placeholder source, and Vector lets only one component claim it.
        if kind == "file_descriptor" && config.options.get("fd").and_then(Value::as_u64) == Some(0)
        {
            bail!("file descriptor 0 (stdin) is already used by the generated config");
        }
        Ok(Self { id, kind, config })
    }
}

impl Source for GenericSource {
    fn id(&self) -> String {
        self.id.clone()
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

    fn sourcetype(&self) -> SourceType {
        SourceType::Vector(self.kind.clone())
    }

    /// Uses the product as the component name when there is one, so component
    /// ids say what the events are (`source-aws_cloudtrail_<id>`) rather than
    /// how they arrive.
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

    fn logsource(&self) -> Logsource {
        Logsource {
            vendor: self.config.logsource.get("vendor").cloned(),
            product: self.config.logsource.get("product").cloned(),
            service: self.config.logsource.get("service").cloned(),
        }
    }

    fn config(&self) -> &dyn erased_serde::Serialize {
        &self.config
    }

    fn public_config(&self) -> Result<Value> {
        let mut config = self.config.clone();
        config.options = catalog::redact(&self.kind, &config.options);
        Ok(serde_json::to_value(config)?)
    }

    /// Returns the named output that carries the logs, for a source with no
    /// default output and for a `datadog_agent` with `multiple_outputs` set.
    fn source_output(&self) -> Option<String> {
        let spec = catalog::spec(&self.kind)?;
        spec.log_output.clone().or_else(|| {
            let multiple = self
                .config
                .options
                .get("multiple_outputs")
                .and_then(Value::as_bool);
            (multiple == Some(true)).then(|| "logs".to_string())
        })
    }

    fn vector_component(&self) -> Result<Component> {
        component(catalog::vector_config(&self.kind, &self.config.options))
    }

    /// Maps events to OCSF with the VRL saved on the source.
    fn normalize(&self, _ctx: &RenderCtx) -> Transform {
        Transform::remap(self.config.vrl.clone())
    }

    fn preprocess(&self) -> Option<Transform> {
        self.config
            .preprocess
            .as_ref()
            .filter(|v| !v.trim().is_empty())
            .map(|v| Transform::remap(v.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::naming;
    use serde_json::json;

    fn kafka(options: Value) -> Result<GenericSource> {
        GenericSource::new(
            "kafka".into(),
            "k1".into(),
            serde_json::from_value(json!({
                "name": "Firewall topic",
                "logsource": { "product": "paloalto" },
                "vrl": ".class_uid = 4001",
                "options": options,
            }))
            .unwrap(),
        )
    }

    #[test]
    fn invalid_options_or_missing_vrl_are_rejected() {
        let err = kafka(json!({ "bootstrap_servers": "k:9092" }))
            .err()
            .unwrap();
        assert!(err.to_string().contains("group_id: required"), "{err}");

        let no_vrl = GenericSource::new(
            "kafka".into(),
            "k1".into(),
            serde_json::from_value(json!({
                "vrl": "  ",
                "options": { "bootstrap_servers": "k:9092", "group_id": "g", "topics": ["t"] }
            }))
            .unwrap(),
        );
        assert!(no_vrl.err().unwrap().to_string().contains("VRL"));
    }

    #[test]
    fn the_pipeline_uses_the_options_and_the_user_vrl() {
        let source =
            kafka(json!({ "bootstrap_servers": "k:9092", "group_id": "g", "topics": ["t"] }))
                .unwrap();
        assert_eq!(source.sourcetype().to_string(), "kafka");
        assert_eq!(source.name(), "Firewall topic");
        assert!(source.preprocess().is_none());

        let pipeline = source.pipeline(&RenderCtx::default()).unwrap();
        let source_id = naming::source("kafka", "k1");
        let rendered = toml::to_string(&pipeline.sources[&source_id]).unwrap();
        assert!(rendered.contains("type = \"kafka\""), "{rendered}");
        assert!(
            rendered.contains("bootstrap_servers = \"k:9092\""),
            "{rendered}"
        );

        let ocsf = toml::to_string(&pipeline.transforms[&naming::ocsf("kafka", "k1")]).unwrap();
        assert!(ocsf.contains(".class_uid = 4001"), "{ocsf}");
        assert!(!ocsf.contains("remap.vrl"), "{ocsf}");
    }

    #[test]
    fn a_source_with_named_outputs_is_read_from_its_logs_output() {
        let otel = GenericSource::new(
            "opentelemetry".into(),
            "o1".into(),
            serde_json::from_value(json!({
                "vrl": ".",
                "options": {
                    "grpc": { "address": "0.0.0.0:4317" },
                    "http": { "address": "0.0.0.0:4318" }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let pipeline = otel.pipeline(&RenderCtx::default()).unwrap();
        let logsource =
            toml::to_string(&pipeline.transforms[&naming::logsource("opentelemetry", "o1")])
                .unwrap();
        assert!(
            logsource.contains(&format!(
                "\"{}.logs\"",
                naming::source("opentelemetry", "o1")
            )),
            "{logsource}"
        );

        // A Kafka source reads the default output.
        let source =
            kafka(json!({ "bootstrap_servers": "k:9092", "group_id": "g", "topics": ["t"] }))
                .unwrap();
        assert!(source.source_output().is_none());
    }

    #[test]
    fn an_old_flat_okta_config_migrates_to_the_product() {
        let old = json!({
            "type": "okta", "domain": "acme.okta.com", "token": "t",
            "scrape_interval_secs": null, "since": null
        });
        let (kind, migrated) = migrate("okta", old).unwrap();
        assert_eq!(kind, "okta");
        assert_eq!(
            migrated["options"],
            json!({ "domain": "acme.okta.com", "token": "t" })
        );
        assert_eq!(migrated["name"], "acme.okta.com");
        assert_eq!(
            migrated["logsource"],
            json!({ "vendor": "okta", "product": "audit" })
        );
        assert_eq!(migrated["product"], "okta");
        assert_eq!(
            migrated["vrl"].as_str(),
            products::product("okta").unwrap().vrl.as_deref()
        );

        // A new-shape config is left as it is; a type that was never a
        // dedicated source is not a legacy one.
        let new = json!({ "vrl": ".", "options": { "domain": "d", "token": "t" } });
        assert_eq!(
            migrate("okta", new.clone()),
            Some(("okta".to_string(), new))
        );
        assert_eq!(migrate("kafka", json!({ "a": 1 })), None);

        let source = GenericSource::new(
            "okta".into(),
            "o1".into(),
            serde_json::from_value(migrated).unwrap(),
        )
        .unwrap();
        assert_eq!(source.name(), "acme.okta.com");
        assert_eq!(source.sourcetype().to_string(), "okta");
        assert_eq!(source.output(), naming::ocsf("okta", "o1"));
    }

    #[test]
    fn an_old_cloudtrail_source_becomes_aws_s3_with_the_same_component_ids() {
        let old = json!({
            "type": "aws_s3",
            "auth": { "imds": null, "region": null },
            "sqs": { "queue_url": "https://sqs.us-east-1.amazonaws.com/1/trail" },
            "region": "us-east-1",
            "decoding": { "codec": "json" }
        });
        let (kind, mut migrated) = migrate("aws_cloudtrail", old).unwrap();
        assert_eq!(kind, "aws_s3");
        let product = products::product("aws_cloudtrail").unwrap();
        assert_eq!(
            migrated["vrl"].as_str(),
            Some(product.vrl.as_deref().unwrap_or_default())
        );
        if product.vrl.is_none() {
            // The mapping is left out of this build (it did not compile; see
            // products.json `skipped_vrl`). The source is skipped at load...
            let config = serde_json::from_value(migrated.clone()).unwrap();
            assert!(GenericSource::new(kind.clone(), "ct1".into(), config).is_err());
            // ...until there is a mapping. Use a stand-in to check the rest.
            migrated["vrl"] = json!(".class_uid = 6003");
        }
        let vrl = migrated["vrl"].as_str().unwrap().to_string();
        let source = GenericSource::new(
            kind,
            "ct1".into(),
            serde_json::from_value(migrated).unwrap(),
        )
        .unwrap();
        assert_eq!(source.name(), "https://sqs.us-east-1.amazonaws.com/1/trail");
        assert_eq!(source.product().as_deref(), Some("aws_cloudtrail"));

        let pipeline = source.pipeline(&RenderCtx::default()).unwrap();
        let raw =
            toml::to_string(&pipeline.sources[&naming::source("aws_cloudtrail", "ct1")]).unwrap();
        assert!(raw.contains("type = \"aws_s3\""), "{raw}");
        assert!(raw.contains("compression = \"auto\""), "{raw}");
        let pre =
            toml::to_string(&pipeline.transforms[&naming::pre("aws_cloudtrail", "ct1")]).unwrap();
        assert!(pre.contains(".Records"), "{pre}");
        let ocsf = &pipeline.transforms[&naming::ocsf("aws_cloudtrail", "ct1")];
        assert_eq!(ocsf.source.as_deref(), Some(vrl.as_str()));
        assert!(ocsf.file.is_none());
    }

    #[test]
    fn a_new_source_for_a_product_gets_its_preset_and_mapping() {
        let mut config: GenericConfig = serde_json::from_value(json!({
            "product": "aws_cloudtrail",
            "options": {
                "sqs": { "queue_url": "https://sqs/q" },
                "compression": "none"
            }
        }))
        .unwrap();
        apply_product("aws_s3", &mut config).unwrap();
        assert_eq!(config.delivery.as_deref(), Some("s3_sqs"));
        assert_eq!(config.options["compression"], "auto");
        assert_eq!(config.options["decoding"], json!({ "codec": "json" }));
        assert_eq!(config.preprocess.as_deref(), Some(". = .Records"));
        let mapping = products::product("aws_cloudtrail").unwrap().vrl.clone();
        assert_eq!(config.vrl, mapping.unwrap_or_default());
        assert_eq!(config.logsource["service"], "cloudtrail");

        // The user's own VRL and logsource are kept.
        let mut own: GenericConfig = serde_json::from_value(json!({
            "product": "aws_cloudtrail", "vrl": ".class_uid = 1", "logsource": { "product": "mine" },
            "options": { "sqs": { "queue_url": "https://sqs/q" } }
        }))
        .unwrap();
        apply_product("aws_s3", &mut own).unwrap();
        assert_eq!(own.vrl, ".class_uid = 1");
        assert_eq!(own.logsource["product"], "mine");

        // A product with no mapping needs the user's VRL.
        let mut s1: GenericConfig = serde_json::from_value(json!({
            "product": "sentinelone", "delivery": "syslog",
            "options": { "mode": "tcp", "address": "0.0.0.0:514" }
        }))
        .unwrap();
        apply_product("syslog", &mut s1).unwrap();
        assert!(
            GenericSource::new("syslog".into(), "s".into(), s1)
                .err()
                .unwrap()
                .to_string()
                .contains("VRL")
        );

        // The delivery must use the source's transport.
        let mut wrong: GenericConfig =
            serde_json::from_value(json!({ "product": "aws_cloudtrail", "delivery": "s3_sqs" }))
                .unwrap();
        assert!(apply_product("kafka", &mut wrong).is_err());
    }

    #[test]
    fn file_descriptor_zero_is_rejected() {
        let fd0 = GenericSource::new(
            "file_descriptor".into(),
            "f1".into(),
            serde_json::from_value(json!({ "vrl": ".", "options": { "fd": 0 } })).unwrap(),
        );
        assert!(fd0.err().unwrap().to_string().contains("stdin"));
    }

    #[test]
    fn the_public_config_hides_secrets_and_the_saved_config_keeps_them() {
        let source = kafka(json!({
            "bootstrap_servers": "k:9092", "group_id": "g", "topics": ["t"],
            "sasl": { "enabled": true, "username": "u", "password": "p" }
        }))
        .unwrap();
        assert_eq!(
            source.public_config().unwrap()["options"]["sasl"]["password"],
            catalog::REDACTED
        );
        let saved = serde_json::to_value(source.config()).unwrap();
        assert_eq!(saved["options"]["sasl"]["password"], "p");
    }
}
