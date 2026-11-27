//! The OCSF class schemas, as DuckDB types.
//!
//! StrIEM's OCSF schemas are Parquet message schemas, one per class
//! (`<schema dir>/<category>/<class>.parquet.schema`), the same files that the
//! Local Files destination writes with. This module reads one into a DuckDB
//! row type: a group is a `STRUCT`, a `(LIST)` group a `T[]`, and the
//! annotated primitives their DuckDB types. Fields that OCSF nests too deeply
//! or that form cycles are `JSON` in the schemas, so any object fits them.

use std::collections::BTreeMap;
use std::fmt::{self, Write};
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};

/// A DuckDB column type.
#[derive(Debug, Clone, PartialEq)]
pub enum Type {
    Varchar,
    Json,
    TinyInt,
    SmallInt,
    Integer,
    BigInt,
    /// OCSF timestamps: epoch milliseconds.
    Timestamp,
    Boolean,
    Double,
    List(Box<Type>),
    Struct(Vec<Field>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    pub name: String,
    pub ty: Type,
    /// `required` in the schema.
    pub required: bool,
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Type::Varchar => f.write_str("VARCHAR"),
            Type::Json => f.write_str("JSON"),
            Type::TinyInt => f.write_str("TINYINT"),
            Type::SmallInt => f.write_str("SMALLINT"),
            Type::Integer => f.write_str("INTEGER"),
            Type::BigInt => f.write_str("BIGINT"),
            Type::Timestamp => f.write_str("TIMESTAMP"),
            Type::Boolean => f.write_str("BOOLEAN"),
            Type::Double => f.write_str("DOUBLE"),
            Type::List(inner) => write!(f, "{inner}[]"),
            Type::Struct(fields) => {
                f.write_str("STRUCT(")?;
                for (i, field) in fields.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{} {}", quote_ident(&field.name), field.ty)?;
                }
                f.write_char(')')
            }
        }
    }
}

/// Quotes an SQL identifier. Every identifier is quoted, because OCSF has
/// names like `type` and `desc`.
pub fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// One OCSF class: its table name and columns.
#[derive(Debug, Clone)]
pub struct ClassSchema {
    /// The class short name, which is also the table name (`api_activity`).
    pub name: String,
    pub columns: Vec<Field>,
}

impl ClassSchema {
    /// Returns the whole row as one `STRUCT` type, for casting an event.
    pub fn row_type(&self) -> Type {
        Type::Struct(self.columns.clone())
    }

    /// The column list for `CREATE TABLE`.
    pub fn column_ddl(&self) -> String {
        self.columns
            .iter()
            .map(|c| format!("{} {}", quote_ident(&c.name), c.ty))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Parses a Parquet message schema (the text form that Vector and parquet-mr
/// use) into a [`ClassSchema`].
pub fn parse(text: &str) -> Result<ClassSchema> {
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .enumerate();
    let (_, first) = lines.next().ok_or_else(|| anyhow!("empty schema"))?;
    let name = first
        .strip_prefix("message ")
        .and_then(|rest| rest.strip_suffix('{'))
        .map(str::trim)
        .ok_or_else(|| anyhow!("expected `message <name> {{`, found `{first}`"))?
        .to_string();
    let columns = parse_fields(&mut lines)?;
    if let Some((n, extra)) = lines.next() {
        bail!("line {}: unexpected `{extra}` after the message", n + 1);
    }
    Ok(ClassSchema { name, columns })
}

/// Parses fields up to and including the closing `}` of the current group.
fn parse_fields<'a, I>(lines: &mut I) -> Result<Vec<Field>>
where
    I: Iterator<Item = (usize, &'a str)>,
{
    let mut fields = Vec::new();
    loop {
        let (n, line) = lines.next().ok_or_else(|| anyhow!("unclosed group"))?;
        if line == "}" {
            return Ok(fields);
        }
        let at = || format!("line {}: `{line}`", n + 1);
        let (repetition, rest) = line.split_once(' ').with_context(at)?;
        let required = match repetition {
            "required" => true,
            "optional" => false,
            _ => bail!("{}: expected required or optional", at()),
        };
        if let Some(group) = rest.strip_prefix("group ") {
            let group = group.strip_suffix('{').with_context(at)?.trim();
            let (name, annotation) = split_annotation(group);
            let ty = if annotation == Some("LIST") {
                parse_list(lines).with_context(at)?
            } else {
                Type::Struct(parse_fields(lines)?)
            };
            fields.push(Field {
                name: name.to_string(),
                ty,
                required,
            });
        } else {
            let (name, ty) = parse_primitive(rest).with_context(at)?;
            fields.push(Field {
                name,
                ty,
                required,
            });
        }
    }
}

/// Parses the body of a `(LIST)` group: `repeated group list { <element> }`,
/// then the group's closing `}`.
fn parse_list<'a, I>(lines: &mut I) -> Result<Type>
where
    I: Iterator<Item = (usize, &'a str)>,
{
    let (_, repeated) = lines.next().ok_or_else(|| anyhow!("empty list"))?;
    if repeated != "repeated group list {" {
        bail!("expected `repeated group list {{`, found `{repeated}`");
    }
    let mut elements = parse_fields(lines)?;
    let element = match (elements.pop(), elements.is_empty()) {
        (Some(e), true) if e.name == "element" => e.ty,
        _ => bail!("a list must hold exactly one `element`"),
    };
    let (_, close) = lines.next().ok_or_else(|| anyhow!("unclosed list"))?;
    if close != "}" {
        bail!("expected `}}` after the list, found `{close}`");
    }
    Ok(Type::List(Box::new(element)))
}

/// `binary name (STRING);` -> (`name`, VARCHAR).
fn parse_primitive(rest: &str) -> Result<(String, Type)> {
    let rest = rest.strip_suffix(';').ok_or_else(|| anyhow!("missing `;`"))?;
    let (physical, rest) = rest.split_once(' ').ok_or_else(|| anyhow!("missing name"))?;
    let (name, annotation) = split_annotation(rest.trim());
    let ty = match (physical, annotation) {
        ("binary", Some("STRING") | None) => Type::Varchar,
        ("binary", Some("JSON")) => Type::Json,
        ("int32", Some("INTEGER(8,true)")) => Type::TinyInt,
        ("int32", Some("INTEGER(16,true)")) => Type::SmallInt,
        ("int32", None) => Type::Integer,
        ("int64", None) => Type::BigInt,
        ("int64", Some(a)) if a.starts_with("TIMESTAMP(MILLIS") => Type::Timestamp,
        ("boolean", None) => Type::Boolean,
        ("double", None) => Type::Double,
        ("float", None) => Type::Double,
        (p, a) => bail!("unsupported type {p} {a:?}"),
    };
    Ok((name.to_string(), ty))
}

/// `name (ANNOTATION)` -> (`name`, `ANNOTATION`).
fn split_annotation(text: &str) -> (&str, Option<&str>) {
    match text.split_once(" (") {
        Some((name, annotation)) => (name.trim(), annotation.strip_suffix(')')),
        None => (text.trim(), None),
    }
}

/// The OCSF class map that StrIEM's API embeds: `class_uid` -> class name.
const OCSF_CLASS_CATEGORY: &str = include_str!("../../api/ocsf_class_category.json");

/// Every class schema found in `dir`, by `class_uid`. A class with no schema
/// file is left out (its events go to the `unknown` table). A schema file that
/// does not parse fails the load: it is a broken install, not bad data.
pub fn load_dir(dir: &Path) -> Result<BTreeMap<i64, ClassSchema>> {
    #[derive(serde::Deserialize)]
    struct OcsfMap {
        categories: BTreeMap<String, String>,
        classes: BTreeMap<String, String>,
    }
    let map: OcsfMap = serde_json::from_str(OCSF_CLASS_CATEGORY)?;
    let mut out = BTreeMap::new();
    for (uid, name) in &map.classes {
        let Ok(uid) = uid.parse::<i64>() else {
            continue;
        };
        let Some(category) = map.categories.get(&(uid / 1000).to_string()) else {
            continue;
        };
        let path = dir.join(category).join(format!("{name}.parquet.schema"));
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| path.display().to_string()),
        };
        let schema = parse(&text).with_context(|| path.display().to_string())?;
        out.insert(uid, schema);
    }
    if out.is_empty() {
        bail!("no OCSF class schemas under {}", dir.display());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
message api_activity {
  optional binary action (STRING);
  required int32 activity_id (INTEGER(8,true));
  required int64 time (TIMESTAMP(MILLIS,true));
  optional int32 count;
  optional group actor {
    optional binary desc (STRING);
    optional binary data (JSON);
    optional group authorizations (LIST) {
      repeated group list {
        optional group element {
          optional boolean is_applied;
        }
      }
    }
  }
  optional group labels (LIST) {
    repeated group list {
      optional binary element (STRING);
    }
  }
}
"#;

    #[test]
    fn a_message_becomes_duckdb_columns() {
        let s = parse(SAMPLE).unwrap();
        assert_eq!(s.name, "api_activity");
        assert_eq!(
            s.column_ddl(),
            r#""action" VARCHAR, "activity_id" TINYINT, "time" TIMESTAMP, "count" INTEGER, "actor" STRUCT("desc" VARCHAR, "data" JSON, "authorizations" STRUCT("is_applied" BOOLEAN)[]), "labels" VARCHAR[]"#
        );
        assert!(s.columns[1].required);
        assert!(!s.columns[0].required);
    }

    #[test]
    fn a_broken_schema_says_where() {
        let err = parse("message x {\n  optional int96 t;\n}").unwrap_err();
        assert!(format!("{err:#}").contains("line 2"), "{err:#}");
        assert!(parse("message x {\n  optional binary a (STRING);\n").is_err());
    }

    #[test]
    fn every_shipped_schema_parses() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/parquet/ocsf/v1.8.0");
        let all = load_dir(&dir).unwrap();
        assert!(all.len() >= 70, "{}", all.len());
        assert_eq!(all[&6003].name, "api_activity");
        assert_eq!(all[&2004].name, "detection_finding");
    }
}
