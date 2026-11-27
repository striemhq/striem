//! Typed model of a Vector component graph.
//!
//! StrIEM builds the Vector config by merging one [`Pipeline`] fragment per
//! source and per sink onto a boilerplate [`VectorConfig`]. Components are
//! keyed by their Vector id, so a merge is a plain union of maps, and a
//! component that several fragments share (such as the one HTTP listener
//! behind every HTTP source) collapses into a single entry with no special
//! handling.

use std::collections::BTreeMap;

use anyhow::Result;
use serde::Serialize;

/// A Vector source or sink body, as a TOML table with keys such as `type`,
/// `address`, and `inputs`.
pub type Component = toml::Value;

/// Makes a [`Component`] table from a component configuration.
pub fn component(body: impl Serialize) -> Result<Component> {
    Ok(toml::Value::try_from(body)?)
}

/// Holds deployment-wide settings that a pipeline needs to render but that no
/// single source or sink owns.
#[derive(Clone, Default)]
pub struct RenderCtx {
    /// The bind address for the shared HTTP input listener, if one is configured.
    pub http_address: Option<String>,
}

/// One named route of an `exclusive_route` transform. The transform checks
/// each event against the routes in order and sends it to the first route
/// whose condition matches.
/// Each route is the output port `<transform>.<name>`.
#[derive(Serialize, Clone)]
pub struct Route {
    pub name: String,
    /// The VRL boolean expression that selects events for this route.
    pub condition: String,
}

/// A Vector `transform` component.
#[derive(Serialize, Default, Clone)]
pub struct Transform {
    #[serde(flatten)]
    pub transform_type: TransformType,
    pub inputs: Vec<String>,
    /// The inline VRL program (for `remap`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The path to a VRL program file (for `remap`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// The VRL condition (for `filter`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    /// The named routes (for `exclusive_route`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routes: Option<Vec<Route>>,
}

#[derive(Serialize, Clone, Default)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TransformType {
    #[default]
    Remap,
    Filter,
    ExclusiveRoute,
}

impl Transform {
    /// A `remap` transform that runs an inline VRL program.
    pub fn remap(source: impl Into<String>) -> Self {
        Transform {
            transform_type: TransformType::Remap,
            source: Some(source.into()),
            ..Default::default()
        }
    }

    /// A `remap` transform that runs a VRL program from a file.
    pub fn remap_file(file: impl Into<String>) -> Self {
        Transform {
            transform_type: TransformType::Remap,
            file: Some(file.into()),
            ..Default::default()
        }
    }

    /// A `filter` transform that keeps only the events that match `condition`.
    pub fn filter(condition: impl Into<String>) -> Self {
        Transform {
            transform_type: TransformType::Filter,
            condition: Some(condition.into()),
            ..Default::default()
        }
    }

    /// An `exclusive_route` transform. It splits the stream into one output port
    /// for each route. The first matching route wins.
    pub fn exclusive_route(routes: Vec<Route>) -> Self {
        Transform {
            transform_type: TransformType::ExclusiveRoute,
            routes: Some(routes),
            ..Default::default()
        }
    }

    /// Sets the inputs of this transform (the ids of the upstream components).
    pub fn with_inputs<I, S>(mut self, inputs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.inputs = inputs.into_iter().map(Into::into).collect();
        self
    }
}

/// The Vector components that one source or sink contributes to the config.
#[derive(Default)]
pub struct Pipeline {
    pub sources: BTreeMap<String, Component>,
    pub transforms: BTreeMap<String, Transform>,
    pub sinks: BTreeMap<String, Component>,
}

/// The top-level Vector schema options.
#[derive(Serialize)]
pub struct Schema {
    pub log_namespace: bool,
}

impl Default for Schema {
    fn default() -> Self {
        // Turn on the log namespace, so Vector keeps source metadata apart from
        // the event body.
        Schema {
            log_namespace: true,
        }
    }
}

/// A complete Vector configuration document. It has the boilerplate and the
/// merged pipelines of every source and sink.
#[derive(Serialize, Default)]
pub struct VectorConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api: Option<Component>,
    pub schema: Schema,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub sources: BTreeMap<String, Component>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub transforms: BTreeMap<String, Transform>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub sinks: BTreeMap<String, Component>,
}

impl VectorConfig {
    /// Merges a source or sink [`Pipeline`] into this document. Components with
    /// the same id merge into one, which is how every HTTP source shares one
    /// listener.
    pub fn merge(&mut self, pipeline: Pipeline) {
        self.sources.extend(pipeline.sources);
        self.transforms.extend(pipeline.transforms);
        self.sinks.extend(pipeline.sinks);
    }
}

/// Builds the Vector component ids for a source's normalization chain. Every
/// caller uses these functions, so the ids stay consistent.
pub mod naming {
    use std::fmt::Display;

    /// The raw source component: `source-<type>_<id>`.
    pub fn source(sourcetype: impl Display, id: &str) -> String {
        format!("source-{}_{}", sourcetype, id)
    }

    /// An optional preprocessing transform: `pre-<type>_<id>`.
    pub fn pre(sourcetype: impl Display, id: &str) -> String {
        format!("pre-{}_{}", sourcetype, id)
    }

    /// The logsource-tag transform: `logsource-<type>_<id>`.
    pub fn logsource(sourcetype: impl Display, id: &str) -> String {
        format!("logsource-{}_{}", sourcetype, id)
    }

    /// The last node, whose output is OCSF: `ocsf-<type>_<id>`.
    pub fn ocsf(sourcetype: impl Display, id: &str) -> String {
        format!("ocsf-{}_{}", sourcetype, id)
    }
}
