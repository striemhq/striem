//! A source for any Vector source type in the [catalog](super::catalog).
//!
//! Vector's sources are transports (Kafka, syslog, S3, ...). There is no OCSF
//! remap for "a Kafka topic", so each source of this kind carries the VRL that
//! maps its events to OCSF, like the HTTP source. Its pipeline is the standard
//! one: `source-<type>_<id> -> logsource-<type>_<id> -> ocsf-<type>_<id>`.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{Logsource, Source, SourceType, catalog};
use crate::graph::{Component, RenderCtx, Transform, component};

/// What the service saves for a source of this kind.
#[derive(Serialize, Deserialize, Clone)]
pub struct GenericConfig {
    /// A clear name for the UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The Sigma logsource taxonomy: `vendor`, `product`, `service`.
    #[serde(default)]
    pub logsource: BTreeMap<String, String>,
    /// The VRL that maps the source's events to OCSF.
    pub vrl: String,
    /// The options of the Vector source, without `type`.
    #[serde(default)]
    pub options: Map<String, Value>,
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
        if kind == "file_descriptor" && config.options.get("fd").and_then(Value::as_u64) == Some(0) {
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
        self.config.name.clone().filter(|n| !n.is_empty()).unwrap_or_else(|| {
            let title = catalog::spec(&self.kind).map_or(self.kind.as_str(), |s| s.title.as_str());
            format!("{title} ({})", self.id)
        })
    }

    fn sourcetype(&self) -> SourceType {
        SourceType::Vector(self.kind.clone())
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

    /// A source with no default output sends its logs on a named one. A
    /// `datadog_agent` with `multiple_outputs` does too.
    fn source_output(&self) -> Option<String> {
        let spec = catalog::spec(&self.kind)?;
        spec.log_output.clone().or_else(|| {
            let multiple = self.config.options.get("multiple_outputs").and_then(Value::as_bool);
            (multiple == Some(true)).then(|| "logs".to_string())
        })
    }

    fn vector_component(&self) -> Result<Component> {
        component(catalog::vector_config(&self.kind, &self.config.options))
    }

    /// The user's VRL, in place of a remap file for the source type.
    fn normalize(&self, _ctx: &RenderCtx) -> Transform {
        Transform::remap(self.config.vrl.clone())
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
        let err = kafka(json!({ "bootstrap_servers": "k:9092" })).err().unwrap();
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
        let source = kafka(json!({ "bootstrap_servers": "k:9092", "group_id": "g", "topics": ["t"] })).unwrap();
        assert_eq!(source.sourcetype().to_string(), "kafka");
        assert_eq!(source.name(), "Firewall topic");

        let pipeline = source.pipeline(&RenderCtx::default()).unwrap();
        let source_id = naming::source("kafka", "k1");
        let rendered = toml::to_string(&pipeline.sources[&source_id]).unwrap();
        assert!(rendered.contains("type = \"kafka\""), "{rendered}");
        assert!(rendered.contains("bootstrap_servers = \"k:9092\""), "{rendered}");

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
        let logsource = toml::to_string(&pipeline.transforms[&naming::logsource("opentelemetry", "o1")]).unwrap();
        assert!(logsource.contains(&format!("\"{}.logs\"", naming::source("opentelemetry", "o1"))), "{logsource}");

        // A Kafka source reads the default output.
        let source = kafka(json!({ "bootstrap_servers": "k:9092", "group_id": "g", "topics": ["t"] })).unwrap();
        assert!(source.source_output().is_none());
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
        assert_eq!(source.public_config().unwrap()["options"]["sasl"]["password"], catalog::REDACTED);
        let saved = serde_json::to_value(source.config()).unwrap();
        assert_eq!(saved["options"]["sasl"]["password"], "p");
    }
}
