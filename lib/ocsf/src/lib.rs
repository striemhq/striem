//! The OCSF version StrIEM targets, and everything that follows from it.
//!
//! Several crates need the same facts about OCSF: which version the events
//! claim to be, which classes exist and what they are called, and where each
//! class's Parquet schema sits. They used to reach for them with string
//! literals and relative paths of their own, so moving to a new OCSF version
//! meant hunting those down. This crate keeps them in one place: bump
//! [`version!`] and replace `ocsf_class_category.json` and the schema files,
//! and everything else follows.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::LazyLock;

/// The OCSF version, as a literal, so that it can build other constants with
/// `concat!`. Prefer [`VERSION`] everywhere else.
#[macro_export]
macro_rules! version {
    () => {
        "1.8.0"
    };
}

/// The OCSF version StrIEM produces and reads: the `metadata.version` of the
/// events it makes, and the version of its schema files.
pub const VERSION: &str = version!();

/// The class map as JSON text: `{"categories": {uid: name}, "classes": {uid:
/// name}}`. Vector's config embeds it as is, so a VRL program can look names
/// up; Rust code should use [`classes`] and [`class`] instead.
pub const CLASS_MAP_JSON: &str = include_str!("../ocsf_class_category.json");

/// One OCSF event class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Class {
    /// The `class_uid`, such as 6003.
    pub uid: u32,
    /// The class's short name, such as `api_activity`. StrIEM names tables,
    /// routes and sinks after it.
    pub name: &'static str,
    /// The short name of the class's category, such as `application`.
    pub category: &'static str,
}

impl Class {
    /// Where this class's Parquet schema sits, relative to a
    /// [`schemas::parquet_dir`]: `<category>/<name>.parquet.schema`.
    pub fn parquet_schema_file(&self) -> String {
        format!("{}/{}.parquet.schema", self.category, self.name)
    }
}

/// Every OCSF class, in `class_uid` order.
pub fn classes() -> impl Iterator<Item = Class> {
    CLASSES.values().copied()
}

/// The class with this `class_uid`, if OCSF has one.
pub fn class(uid: u32) -> Option<Class> {
    CLASSES.get(&uid).copied()
}

/// The parsed class map. A class whose category is missing from the map is
/// left out, as nothing could place its schema file.
static CLASSES: LazyLock<BTreeMap<u32, Class>> = LazyLock::new(|| {
    #[derive(serde::Deserialize)]
    struct ClassMap {
        categories: BTreeMap<String, String>,
        classes: BTreeMap<String, String>,
    }
    // The map is part of this crate and a test parses it, so a failure here
    // is a broken build, not bad input.
    let map: ClassMap = serde_json::from_str(CLASS_MAP_JSON).expect("the embedded OCSF class map parses");
    // The names live as long as the program; leaking them once lets `Class`
    // stay `Copy` and hand out `&'static str`.
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    let categories: BTreeMap<u32, &'static str> = map
        .categories
        .into_iter()
        .filter_map(|(uid, name)| Some((uid.parse().ok()?, leak(name))))
        .collect();
    map.classes
        .into_iter()
        .filter_map(|(uid, name)| {
            let uid: u32 = uid.parse().ok()?;
            // OCSF numbers each class within its category: 6003 is class 3
            // of category 6.
            let category = *categories.get(&(uid / 1000))?;
            Some((uid, Class { uid, name: leak(name), category }))
        })
        .collect()
});

/// Where StrIEM's OCSF schema files live.
///
/// A schema root holds the schemas of every format and version, such as
/// `/usr/share/striem/schemas` in the images or `schemas/` in this
/// repository. The Parquet schemas for [`VERSION`] are under
/// [`PARQUET_DIR`] in it.
pub mod schemas {
    use super::*;

    /// The Parquet schemas for [`VERSION`], relative to a schema root.
    pub const PARQUET_DIR: &str = concat!("parquet/ocsf/v", version!());

    /// The VRL program, in the Parquet schema directory, that flattens events
    /// into the shape the Parquet schemas expect.
    pub const REMAP_FILE: &str = "remap.vrl";

    /// The environment variable that names the schema root to Vector and to
    /// the services. Deployments set only the root; the code adds
    /// [`PARQUET_DIR`], so the OCSF version is never written into a
    /// deployment file and a version bump needs no deployment change.
    pub const ROOT_ENV: &str = "STRIEM_SCHEMA_ROOT";

    /// The schema root checked into this repository. Only tests and local
    /// runs from a checkout should use it; a deployment gets its schemas
    /// from [`ROOT_ENV`] or a flag.
    pub fn repo_root() -> PathBuf {
        PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../schemas"))
    }

    /// The Parquet schema directory for [`VERSION`] under `root`.
    pub fn parquet_dir(root: impl Into<PathBuf>) -> PathBuf {
        root.into().join(PARQUET_DIR)
    }

    /// The Parquet schema directory checked into this repository.
    pub fn repo_parquet_dir() -> PathBuf {
        parquet_dir(repo_root())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_class_map_parses_and_places_every_class() {
        let raw: serde_json::Value = serde_json::from_str(CLASS_MAP_JSON).unwrap();
        // No class is dropped for want of a category.
        assert_eq!(classes().count(), raw["classes"].as_object().unwrap().len());
        let api = class(6003).unwrap();
        assert_eq!((api.name, api.category), ("api_activity", "application"));
        assert_eq!(api.parquet_schema_file(), "application/api_activity.parquet.schema");
        assert_eq!(class(2004).unwrap().name, "detection_finding");
        assert_eq!(class(42), None);
    }

    #[test]
    fn the_repository_has_a_schema_for_every_class_and_the_remap() {
        let dir = schemas::repo_parquet_dir();
        assert!(dir.ends_with(format!("parquet/ocsf/v{VERSION}")), "{}", dir.display());
        for class in classes() {
            let file = dir.join(class.parquet_schema_file());
            assert!(file.is_file(), "{} has no schema at {}", class.name, file.display());
        }
        assert!(dir.join(schemas::REMAP_FILE).is_file());
    }
}
