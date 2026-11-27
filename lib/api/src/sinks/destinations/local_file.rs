//! Local Files (parquet) destination.
//!
//! Each OCSF class has its own Parquet schema, so a single sink can't encode
//! the mixed `final-ocsf` stream. Instead, this destination builds:
//!
//! 1. a `remap` that flattens events to fit the parquet schemas (`remap.vrl`),
//! 2. an `exclusive_route` that splits the stream into one port for each class,
//!    and
//! 3. one `file` sink for each class. Each sink encodes with that class's
//!    schema.
//!
//! The names of the routes and sinks are the OCSF class short names (for
//! example `api_activity`), from the OCSF class map in `striem_ocsf`.
//! Schema and remap paths are written as
//! `${STRIEM_SCHEMA_ROOT}/parquet/ocsf/v<version>/…`. Vector expands the root
//! when it loads the config, so the schema files only have to exist where
//! Vector runs, and the OCSF version comes from `striem_ocsf` rather than from
//! each deployment.

use std::path::Path;

use serde::{Deserialize, Serialize};
use striem_ocsf::schemas;

use crate::graph::{Pipeline, RenderCtx, Route, Transform, component};
use crate::sinks::{
    BatchEncoding, Encoding, FileBatch, OCSF_INPUT, ParquetSchemaMode, Sink, SinkCategory, SinkType,
};

#[derive(Serialize, Deserialize, Clone)]
pub struct LocalFileSettings {
    pub path: String,
}

pub struct LocalFile {
    pub id: String,
    pub settings: LocalFileSettings,
}

/// The Parquet schema directory as Vector should see it:
/// `${STRIEM_SCHEMA_ROOT}/parquet/ocsf/v<version>`. Vector fills in the root
/// from its own environment when it loads the config, so the paths are right
/// wherever Vector runs, not wherever the API does.
fn schema_dir() -> String {
    format!("${{{}}}/{}", schemas::ROOT_ENV, schemas::PARQUET_DIR)
}

/// An OCSF class and the parquet schema file for it.
struct OcsfClass {
    /// The short name (e.g. `api_activity`).
    name: String,
    /// The numeric `class_uid`. The route condition uses it.
    uid: u32,
    /// The path to the `<class>.parquet.schema` file, for Vector to read.
    schema_file: String,
}

/// Describes the full fan-out layout, built from the embedded JSON. Its paths
/// start with [`schema_dir`], which Vector expands.
struct OcsfLayout {
    /// The path to `remap.vrl` under the schema root.
    remap_file: String,
    classes: Vec<OcsfClass>,
}

/// Makes the layout from the OCSF class map. The schema and remap paths start
/// with [`schema_dir`]. Returns `None` if the map has
/// no classes, which only a broken build causes.
fn ocsf_layout() -> Option<OcsfLayout> {
    let dir = schema_dir();
    let mut classes: Vec<OcsfClass> = striem_ocsf::classes()
        .map(|class| OcsfClass {
            name: class.name.to_string(),
            uid: class.uid,
            schema_file: format!("{dir}/{}", class.parquet_schema_file()),
        })
        .collect();
    if classes.is_empty() {
        return None;
    }
    classes.sort_by(|a, b| a.name.cmp(&b.name));

    Some(OcsfLayout {
        remap_file: format!("{dir}/{}", schemas::REMAP_FILE),
        classes,
    })
}

impl LocalFile {
    /// Builds a single Parquet sink for the whole stream, with an inferred
    /// schema. `pipeline` uses it only when the embedded class map is missing
    /// or empty.
    fn fallback_config(&self) -> SinkType {
        SinkType::File {
            path: format!(
                "{}/%Y-%m-%d.parquet",
                self.settings.path.trim_end_matches('/')
            ),
            encoding: Encoding::default(),
            inputs: vec![OCSF_INPUT.to_string()],
            batch_encoding: BatchEncoding::Parquet {
                schema_mode: ParquetSchemaMode::AutoInfer,
                schema_file: None,
            },
            batch: Some(FileBatch {
                max_events: Some(100_000),
                timeout_secs: Some(300),
            }),
        }
    }

    /// Returns the Hive-partitioned Parquet path for one class, for example
    /// `<base>/class=api_activity/year=%Y/month=%m/day=%d/%H%M%S.parquet`.
    fn class_path(&self, class: &str) -> String {
        Path::new(&self.settings.path)
            .join(format!("class={}", class))
            .join("year=%Y")
            .join("month=%m")
            .join("day=%d")
            .join("%H%M%S")
            .with_extension("parquet")
            .to_string_lossy()
            .into_owned()
    }

    /// The parquet `file` sink for one class. It encodes with the class schema.
    fn class_sink(&self, route_id: &str, class: &OcsfClass) -> SinkType {
        SinkType::File {
            path: self.class_path(&class.name),
            // Required by Vector's schema, but ignored once `batch_encoding` is
            // set.
            encoding: Encoding::default(),
            inputs: vec![format!("{}.{}", route_id, class.name)],
            batch_encoding: BatchEncoding::Parquet {
                schema_mode: ParquetSchemaMode::Relaxed,
                schema_file: Some(class.schema_file.clone()),
            },
            batch: Some(FileBatch {
                max_events: Some(100_000),
                timeout_secs: Some(300),
            }),
        }
    }
}

impl Sink for LocalFile {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn category(&self) -> SinkCategory {
        SinkCategory::Destination
    }

    fn typename(&self) -> String {
        // This is the same as the Vector sink type. It is also the storage type
        // name and the prefix of the `sink-file_<id>` component id.
        "file".to_string()
    }

    fn name(&self) -> String {
        format!("Files ({})", self.settings.path)
    }

    fn pipeline(&self, _ctx: &RenderCtx) -> anyhow::Result<Pipeline> {
        let base = format!("sink-{}_{}", self.typename(), self.id());

        let layout = ocsf_layout();
        let classes = layout
            .as_ref()
            .map(|l| l.classes.as_slice())
            .unwrap_or_default();

        // Fall back to one sink if the embedded class map is missing or empty,
        // which only a broken build causes.
        let (Some(layout), false) = (&layout, classes.is_empty()) else {
            let mut pipeline = Pipeline::default();
            pipeline
                .sinks
                .insert(base, component(self.fallback_config())?);
            return Ok(pipeline);
        };

        let remap_id = format!("{}-remap", base);
        let route_id = format!("{}-route", base);
        let mut pipeline = Pipeline::default();

        // 1. Flatten the events so they fit the parquet schemas.
        pipeline.transforms.insert(
            remap_id.clone(),
            Transform::remap_file(layout.remap_file.clone()).with_inputs([OCSF_INPUT]),
        );

        // 2. Route the events by class_uid.
        let routes = classes
            .iter()
            .map(|c| Route {
                name: c.name.clone(),
                condition: format!(".class_uid == {}", c.uid),
            })
            .collect();
        pipeline.transforms.insert(
            route_id.clone(),
            Transform::exclusive_route(routes).with_inputs([remap_id.as_str()]),
        );

        // 3. Make one parquet sink for each class. Each sink reads that class's
        // route port.
        for class in classes {
            pipeline.sinks.insert(
                format!("{}-{}", base, class.name),
                component(self.class_sink(&route_id, class))?,
            );
        }

        Ok(pipeline)
    }

    fn settings(&self) -> serde_json::Value {
        serde_json::json!({ "path": self.settings.path })
    }
}

/// Returns the Parquet directory of `sink` if it's a Local Files destination.
pub fn storage_path(sink: &dyn Sink) -> Option<String> {
    (sink.typename() == "file")
        .then(|| sink.settings().get("path")?.as_str().map(str::to_string))
        .flatten()
}
