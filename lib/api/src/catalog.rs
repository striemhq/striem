//! A catalog of Vector components (sources or sinks) that StrIEM can
//! configure, generated from Vector's docs: `sources/catalog.json` by
//! `scripts/gen_vector_sources.py`, `sinks/catalog.json` by
//! `scripts/gen_vector_sinks.py` (see the first for the node format). For each
//! component it has the options, their types, and which are required. Option
//! groups that several components share (for example `tls`, `encoding`, or
//! the AWS `auth`) are in `shared`, and options refer to them with
//! `{"$ref": "<name>"}`.
//!
//! [`Catalog`] validates a component's options before the service saves them,
//! because Vector rejects its whole configuration when one component is
//! invalid, and one bad source or sink would stop all ingestion. The catalog
//! also redacts secrets for the API and builds the Vector component config.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Map, Value};

/// The text that the API shows in place of a secret.
pub(crate) const REDACTED: &str = "********";

#[derive(Deserialize)]
pub(crate) struct Catalog {
    pub shared: Map<String, Value>,
    /// The components: `sources` in the source catalog, `sinks` in the sink
    /// catalog.
    #[serde(alias = "sources", alias = "sinks")]
    pub components: BTreeMap<String, Spec>,
}

/// One Vector component type.
#[derive(Deserialize)]
pub(crate) struct Spec {
    pub title: String,
    pub options: Map<String, Value>,
    /// The named output that has the logs, for a source with no default
    /// output (for example `opentelemetry`).
    #[serde(default)]
    pub log_output: Option<String>,
}

impl Catalog {
    /// Parses a generated catalog.
    pub(crate) fn from_json(json: &str) -> Self {
        serde_json::from_str(json).expect("the generated catalog is valid")
    }

    /// The spec of the component type `kind`, if the catalog has it.
    pub(crate) fn spec(&self, kind: &str) -> Option<&Spec> {
        self.components.get(kind)
    }

    /// Returns whether the dotted `path` (`sqs.queue_url`) names an option of the
    /// component `kind`, through objects and the variants of unions.
    #[cfg(test)]
    pub(crate) fn has_option(&self, kind: &str, path: &str) -> bool {
        fn walk(catalog: &Catalog, options: &Map<String, Value>, path: &str) -> bool {
            let (name, rest) = path
                .split_once('.')
                .map_or((path, None), |(n, r)| (n, Some(r)));
            let Some(node) = options.get(name).map(|n| catalog.resolve(n)) else {
                return false;
            };
            let Some(rest) = rest else { return true };
            if let Some(fields) = options_of(node) {
                return walk(catalog, fields, rest);
            }
            node.get("variants")
                .and_then(Value::as_object)
                .is_some_and(|variants| {
                    variants
                        .values()
                        .filter_map(options_of)
                        .any(|o| walk(catalog, o, rest))
                })
        }
        self.spec(kind)
            .is_some_and(|spec| walk(self, &spec.options, path))
    }

    /// Follows a `$ref` to its shared group.
    fn resolve<'a>(&'a self, node: &'a Value) -> &'a Value {
        match node.get("$ref").and_then(Value::as_str) {
            Some(name) => self.shared.get(name).unwrap_or(node),
            None => node,
        }
    }

    /// Returns a sibling option's value as text for a `relevant_when` check,
    /// falling back to the sibling's default when it's unset.
    fn sibling_text(
        &self,
        name: &str,
        schema: &Map<String, Value>,
        values: &Map<String, Value>,
    ) -> Option<String> {
        let value = values.get(name).filter(|v| !v.is_null()).or_else(|| {
            schema
                .get(name)
                .map(|n| self.resolve(n))
                .and_then(|n| n.get("default"))
        })?;
        Some(match value {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
    }

    /// Returns whether an option applies, from its `relevant_when` condition. The catalog
    /// uses only `key = "value"` clauses, joined by `or`.
    fn is_relevant(
        &self,
        node: &Value,
        schema: &Map<String, Value>,
        values: &Map<String, Value>,
    ) -> bool {
        let Some(condition) = node.get("relevant_when").and_then(Value::as_str) else {
            return true;
        };
        condition.split(" or ").any(|clause| {
            let Some((key, expected)) = clause.split_once('=') else {
                return true;
            };
            let expected = expected.trim().trim_matches('"');
            self.sibling_text(key.trim(), schema, values).as_deref() == Some(expected)
        })
    }

    /// Validates the options for the Vector component `kind` and returns every
    /// problem, each with its option path.
    pub(crate) fn validate(
        &self,
        kind: &str,
        options: &Map<String, Value>,
    ) -> Result<(), Vec<String>> {
        let Some(spec) = self.spec(kind) else {
            return Err(vec![format!("unknown Vector source type '{kind}'")]);
        };
        let mut errors = Vec::new();
        self.check_object(&spec.options, options, "", &mut errors);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    fn check_object(
        &self,
        schema: &Map<String, Value>,
        values: &Map<String, Value>,
        path: &str,
        errors: &mut Vec<String>,
    ) {
        for (name, value) in values {
            let at = format!("{path}{name}");
            let Some(node) = schema.get(name).map(|n| self.resolve(n)) else {
                errors.push(format!("{at}: unknown option"));
                continue;
            };
            if value.is_null() {
                continue;
            }
            if !self.is_relevant(node, schema, values) {
                let condition = node["relevant_when"].as_str().unwrap_or_default();
                errors.push(format!("{at}: only applies when {condition}"));
                continue;
            }
            self.check_value(node, value, &at, errors);
        }
        for (name, node) in schema {
            let node = self.resolve(node);
            if is_required(node)
                && node.get("default").is_none()
                && self.is_relevant(node, schema, values)
                && is_unset(values.get(name))
            {
                errors.push(format!("{path}{name}: required"));
            }
        }
    }

    fn check_value(&self, node: &Value, value: &Value, at: &str, errors: &mut Vec<String>) {
        let ok = match node_type(node) {
            "string" => match value.as_str() {
                Some(s) => match node.get("enum").and_then(Value::as_object) {
                    Some(choices) if !choices.contains_key(s) => {
                        let choices: Vec<&str> = choices.keys().map(String::as_str).collect();
                        errors.push(format!("{at}: must be one of {}", choices.join(", ")));
                        true
                    }
                    _ => true,
                },
                None => false,
            },
            "char" => value.as_str().is_some_and(|s| s.chars().count() == 1),
            "bool" => value.is_boolean(),
            "uint" => value.is_u64(),
            "float" => value.is_number(),
            "array" => match value.as_array() {
                Some(items) => {
                    if let Some(item) = node.get("items") {
                        for (i, v) in items.iter().enumerate() {
                            self.check_value(item, v, &format!("{at}[{i}]"), errors);
                        }
                    }
                    true
                }
                None => false,
            },
            "map" => match value.as_object() {
                Some(entries) => {
                    if let Some(values) = node.get("values") {
                        for (k, v) in entries {
                            self.check_value(values, v, &format!("{at}.{k}"), errors);
                        }
                    }
                    true
                }
                None => false,
            },
            "object" => match value.as_object() {
                Some(fields) => {
                    match node.get("variants").and_then(Value::as_object) {
                        Some(variants) => self.check_union(variants, fields, at, errors),
                        None => {
                            if let Some(schema) = options_of(node) {
                                self.check_object(schema, fields, &format!("{at}."), errors);
                            }
                        }
                    }
                    true
                }
                None => false,
            },
            _ => true,
        };
        if !ok {
            let expected = match node_type(node) {
                "uint" => "a whole number of 0 or more",
                "float" => "a number",
                "bool" => "true or false",
                "char" => "one character",
                "array" => "a list",
                "map" | "object" => "an object",
                _ => "a string",
            };
            errors.push(format!("{at}: must be {expected}"));
        }
    }

    /// Checks a union value (for example the AWS `auth`). It passes if it's
    /// valid for at least one variant.
    fn check_union(
        &self,
        variants: &Map<String, Value>,
        fields: &Map<String, Value>,
        at: &str,
        errors: &mut Vec<String>,
    ) {
        for variant in variants.values() {
            let Some(schema) = options_of(variant) else {
                continue;
            };
            let mut attempt = Vec::new();
            self.check_object(schema, fields, &format!("{at}."), &mut attempt);
            if attempt.is_empty() {
                return;
            }
        }
        let described: Vec<String> = variants
            .values()
            .map(|v| {
                let required: Vec<&str> = options_of(v)
                    .map(|o| {
                        o.iter()
                            .filter(|(_, n)| is_required(n))
                            .map(|(k, _)| k.as_str())
                            .collect()
                    })
                    .unwrap_or_default();
                let title = v.get("title").and_then(Value::as_str).unwrap_or("?");
                if required.is_empty() {
                    title.to_string()
                } else {
                    format!("{title} ({})", required.join(", "))
                }
            })
            .collect();
        errors.push(format!("{at}: must match one of: {}", described.join("; ")));
    }

    /// Returns a copy of the options with each secret replaced by [`REDACTED`].
    pub(crate) fn redact(&self, kind: &str, options: &Map<String, Value>) -> Map<String, Value> {
        match self.spec(kind) {
            Some(spec) => self.redact_object(&spec.options, options),
            None => options.clone(),
        }
    }

    fn redact_object(
        &self,
        schema: &Map<String, Value>,
        values: &Map<String, Value>,
    ) -> Map<String, Value> {
        values
            .iter()
            .map(|(name, value)| {
                let value = match schema.get(name).map(|n| self.resolve(n)) {
                    Some(node) => self.redact_value(node, value),
                    None => value.clone(),
                };
                (name.clone(), value)
            })
            .collect()
    }

    fn redact_value(&self, node: &Value, value: &Value) -> Value {
        if node.get("secret").and_then(Value::as_bool).unwrap_or(false) && !value.is_null() {
            return Value::String(REDACTED.to_string());
        }
        let Some(fields) = value.as_object() else {
            return value.clone();
        };
        // A union: a field is a secret if it is a secret in any variant.
        if let Some(variants) = node.get("variants").and_then(Value::as_object) {
            let mut schema = Map::new();
            for variant in variants.values() {
                if let Some(options) = options_of(variant) {
                    schema.extend(options.clone());
                }
            }
            return Value::Object(self.redact_object(&schema, fields));
        }
        match options_of(node) {
            Some(schema) => Value::Object(self.redact_object(schema, fields)),
            None => value.clone(),
        }
    }
}

fn node_type(node: &Value) -> &str {
    node.get("type").and_then(Value::as_str).unwrap_or("")
}

fn is_required(node: &Value) -> bool {
    node.get("required")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn options_of(node: &Value) -> Option<&Map<String, Value>> {
    node.get("options").and_then(Value::as_object)
}

/// Returns whether an option is unset: absent, null, or an empty string.
fn is_unset(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.is_empty(),
        _ => false,
    }
}

/// Builds the Vector component config: the options with nulls removed, plus
/// `type`.
pub(crate) fn vector_config(kind: &str, options: &Map<String, Value>) -> Value {
    fn strip_nulls(value: &Value) -> Value {
        match value {
            Value::Object(map) => Value::Object(
                map.iter()
                    .filter(|(_, v)| !v.is_null())
                    .map(|(k, v)| (k.clone(), strip_nulls(v)))
                    .collect(),
            ),
            Value::Array(items) => Value::Array(items.iter().map(strip_nulls).collect()),
            other => other.clone(),
        }
    }
    let mut config = match strip_nulls(&Value::Object(options.clone())) {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    config.insert("type".to_string(), Value::String(kind.to_string()));
    Value::Object(config)
}
