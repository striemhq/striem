//! The catalog of Vector sources that StrIEM can configure.
//!
//! `catalog.json` is generated from Vector's docs by
//! `scripts/gen_vector_sources.py` (see that script for the node format). For
//! each source it has the options, their types, and which options are required.
//! Option groups that several sources share (for example `tls`, `decoding`, or
//! the AWS `auth`) are in `shared`, and the sources refer to them with
//! `{"$ref": "<name>"}`.
//!
//! This module validates a source's options against the catalog before the
//! service saves the source. Vector rejects its whole configuration when one
//! component is not valid, so a bad source would stop all the ingestion. It
//! also hides the secrets of a config for the API, and makes the Vector
//! component.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::{Map, Value};

/// The generated catalog, as JSON.
const CATALOG_JSON: &str = include_str!("catalog.json");

/// The text that the API shows in place of a secret.
pub(crate) const REDACTED: &str = "********";

#[derive(Deserialize)]
pub(crate) struct Catalog {
    pub shared: Map<String, Value>,
    pub sources: BTreeMap<String, SourceSpec>,
}

#[derive(Deserialize)]
pub(crate) struct SourceSpec {
    pub title: String,
    pub options: Map<String, Value>,
    /// The named output that has the logs, for a source with no default
    /// output (for example `opentelemetry`).
    #[serde(default)]
    pub log_output: Option<String>,
}

pub(crate) fn catalog() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(|| serde_json::from_str(CATALOG_JSON).expect("catalog.json is valid"))
}

/// The catalog as JSON, for the UI.
pub(crate) fn catalog_json() -> &'static str {
    CATALOG_JSON
}

/// The spec of the Vector source type `kind`, if the catalog has it.
pub(crate) fn spec(kind: &str) -> Option<&'static SourceSpec> {
    catalog().sources.get(kind)
}

/// Tells if the dotted `path` (`sqs.queue_url`) names an option of the Vector
/// source `kind`, through objects and the variants of unions.
#[cfg(test)]
pub(crate) fn has_option(kind: &str, path: &str) -> bool {
    fn walk(options: &Map<String, Value>, path: &str) -> bool {
        let (name, rest) = path.split_once('.').map_or((path, None), |(n, r)| (n, Some(r)));
        let Some(node) = options.get(name).map(resolve) else {
            return false;
        };
        let Some(rest) = rest else { return true };
        if let Some(fields) = options_of(node) {
            return walk(fields, rest);
        }
        node.get("variants")
            .and_then(Value::as_object)
            .is_some_and(|variants| variants.values().filter_map(options_of).any(|o| walk(o, rest)))
    }
    spec(kind).is_some_and(|spec| walk(&spec.options, path))
}

/// Follows a `$ref` to its shared group.
fn resolve(node: &Value) -> &Value {
    match node.get("$ref").and_then(Value::as_str) {
        Some(name) => catalog().shared.get(name).unwrap_or(node),
        None => node,
    }
}

fn node_type(node: &Value) -> &str {
    node.get("type").and_then(Value::as_str).unwrap_or("")
}

fn is_required(node: &Value) -> bool {
    node.get("required").and_then(Value::as_bool).unwrap_or(false)
}

fn options_of(node: &Value) -> Option<&Map<String, Value>> {
    node.get("options").and_then(Value::as_object)
}

/// Tells if an option is unset: absent, null, or an empty string.
fn is_unset(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.is_empty(),
        _ => false,
    }
}

/// The value of a sibling option, as text, for a `relevant_when` check. An
/// unset sibling uses its default.
fn sibling_text(name: &str, schema: &Map<String, Value>, values: &Map<String, Value>) -> Option<String> {
    let value = values
        .get(name)
        .filter(|v| !v.is_null())
        .or_else(|| schema.get(name).map(resolve).and_then(|n| n.get("default")))?;
    Some(match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    })
}

/// Tells if an option applies, from its `relevant_when` condition. The catalog
/// uses only `key = "value"` clauses, joined by `or`.
fn is_relevant(node: &Value, schema: &Map<String, Value>, values: &Map<String, Value>) -> bool {
    let Some(condition) = node.get("relevant_when").and_then(Value::as_str) else {
        return true;
    };
    condition.split(" or ").any(|clause| {
        let Some((key, expected)) = clause.split_once('=') else {
            return true;
        };
        let expected = expected.trim().trim_matches('"');
        sibling_text(key.trim(), schema, values).as_deref() == Some(expected)
    })
}

/// Checks the options of the Vector source `kind`. Gives each problem, with the
/// path of the option.
pub(crate) fn validate(kind: &str, options: &Map<String, Value>) -> Result<(), Vec<String>> {
    let Some(spec) = spec(kind) else {
        return Err(vec![format!("unknown Vector source type '{kind}'")]);
    };
    let mut errors = Vec::new();
    check_object(&spec.options, options, "", &mut errors);
    if errors.is_empty() { Ok(()) } else { Err(errors) }
}

fn check_object(
    schema: &Map<String, Value>,
    values: &Map<String, Value>,
    path: &str,
    errors: &mut Vec<String>,
) {
    for (name, value) in values {
        let at = format!("{path}{name}");
        let Some(node) = schema.get(name).map(resolve) else {
            errors.push(format!("{at}: unknown option"));
            continue;
        };
        if value.is_null() {
            continue;
        }
        if !is_relevant(node, schema, values) {
            let condition = node["relevant_when"].as_str().unwrap_or_default();
            errors.push(format!("{at}: only applies when {condition}"));
            continue;
        }
        check_value(node, value, &at, errors);
    }
    for (name, node) in schema {
        let node = resolve(node);
        if is_required(node)
            && node.get("default").is_none()
            && is_relevant(node, schema, values)
            && is_unset(values.get(name))
        {
            errors.push(format!("{path}{name}: required"));
        }
    }
}

fn check_value(node: &Value, value: &Value, at: &str, errors: &mut Vec<String>) {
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
                        check_value(item, v, &format!("{at}[{i}]"), errors);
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
                        check_value(values, v, &format!("{at}.{k}"), errors);
                    }
                }
                true
            }
            None => false,
        },
        "object" => match value.as_object() {
            Some(fields) => {
                match node.get("variants").and_then(Value::as_object) {
                    Some(variants) => check_union(variants, fields, at, errors),
                    None => {
                        if let Some(schema) = options_of(node) {
                            check_object(schema, fields, &format!("{at}."), errors);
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

/// A union (for example the AWS `auth`): the value must be valid for the
/// options of one variant. Any variant that accepts it is enough.
fn check_union(
    variants: &Map<String, Value>,
    fields: &Map<String, Value>,
    at: &str,
    errors: &mut Vec<String>,
) {
    for variant in variants.values() {
        let Some(schema) = options_of(variant) else { continue };
        let mut attempt = Vec::new();
        check_object(schema, fields, &format!("{at}."), &mut attempt);
        if attempt.is_empty() {
            return;
        }
    }
    let described: Vec<String> = variants
        .values()
        .map(|v| {
            let required: Vec<&str> = options_of(v)
                .map(|o| o.iter().filter(|(_, n)| is_required(n)).map(|(k, _)| k.as_str()).collect())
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

/// Gives a copy of the options with each secret replaced by [`REDACTED`].
pub(crate) fn redact(kind: &str, options: &Map<String, Value>) -> Map<String, Value> {
    match spec(kind) {
        Some(spec) => redact_object(&spec.options, options),
        None => options.clone(),
    }
}

fn redact_object(schema: &Map<String, Value>, values: &Map<String, Value>) -> Map<String, Value> {
    values
        .iter()
        .map(|(name, value)| {
            let value = match schema.get(name).map(resolve) {
                Some(node) => redact_value(node, value),
                None => value.clone(),
            };
            (name.clone(), value)
        })
        .collect()
}

fn redact_value(node: &Value, value: &Value) -> Value {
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
        return Value::Object(redact_object(&schema, fields));
    }
    match options_of(node) {
        Some(schema) => Value::Object(redact_object(schema, fields)),
        None => value.clone(),
    }
}

/// The Vector component config: the options without nulls, with the `type`.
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn options(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    fn errors(kind: &str, value: Value) -> Vec<String> {
        validate(kind, &options(value)).err().unwrap_or_default()
    }

    #[test]
    fn the_catalog_loads_and_every_ref_resolves() {
        let catalog = catalog();
        assert!(catalog.sources.len() >= 25, "{}", catalog.sources.len());
        // StrIEM's own inputs and the metrics-only sources are not in it.
        for kind in ["http_server", "host_metrics", "prometheus_scrape"] {
            assert!(spec(kind).is_none(), "{kind} should not be in the catalog");
        }
        fn refs(node: &Value, out: &mut Vec<String>) {
            match node {
                Value::Object(map) => {
                    if let Some(r) = map.get("$ref").and_then(Value::as_str) {
                        out.push(r.to_string());
                    }
                    map.values().for_each(|v| refs(v, out));
                }
                Value::Array(items) => items.iter().for_each(|v| refs(v, out)),
                _ => {}
            }
        }
        let mut found = Vec::new();
        for spec in catalog.sources.values() {
            assert!(!spec.title.is_empty());
            refs(&Value::Object(spec.options.clone()), &mut found);
        }
        for name in &found {
            assert!(catalog.shared.contains_key(name), "unresolved $ref {name}");
        }
        assert!(found.contains(&"aws_auth".to_string()));
    }

    #[test]
    fn a_valid_kafka_config_passes() {
        let ok = json!({
            "bootstrap_servers": "kafka:9092",
            "group_id": "striem",
            "topics": ["logs"],
            "decoding": { "codec": "json" },
            "librdkafka_options": { "client.id": "striem" }
        });
        assert_eq!(errors("kafka", ok), Vec::<String>::new());
    }

    #[test]
    fn problems_are_reported_with_their_path() {
        let errs = errors(
            "kafka",
            json!({
                "bootstrap_servers": "kafka:9092",
                "topics": "logs",
                "nope": 1,
                "decoding": { "codec": "not-a-codec" }
            }),
        );
        assert!(errs.contains(&"group_id: required".to_string()), "{errs:?}");
        assert!(errs.contains(&"topics: must be a list".to_string()), "{errs:?}");
        assert!(errs.contains(&"nope: unknown option".to_string()), "{errs:?}");
        assert!(errs.iter().any(|e| e.starts_with("decoding.codec: must be one of")), "{errs:?}");

        assert!(errors("not_a_source", json!({}))[0].contains("unknown Vector source type"));
    }

    #[test]
    fn relevant_when_decides_what_is_required_and_allowed() {
        // A TCP socket needs an address. A Unix socket needs a path instead.
        assert_eq!(errors("socket", json!({ "mode": "tcp", "address": "0.0.0.0:9000" })), Vec::<String>::new());
        assert_eq!(errors("socket", json!({ "mode": "tcp" })), vec!["address: required"]);
        let errs = errors("socket", json!({ "mode": "unix_stream", "address": "0.0.0.0:9000" }));
        assert!(errs.contains(&"path: required".to_string()), "{errs:?}");
        assert!(errs.iter().any(|e| e.starts_with("address: only applies when")), "{errs:?}");
    }

    #[test]
    fn aws_auth_is_one_of_its_variants() {
        let sqs = |auth: Value| errors("aws_sqs", json!({ "queue_url": "https://sqs/q", "auth": auth }));
        assert_eq!(sqs(json!({})), Vec::<String>::new());
        assert_eq!(sqs(json!({ "region": "us-east-1" })), Vec::<String>::new());
        assert_eq!(
            sqs(json!({ "access_key_id": "AKIA", "secret_access_key": "s" })),
            Vec::<String>::new()
        );
        assert_eq!(sqs(json!({ "credentials_file": "/creds", "profile": "p" })), Vec::<String>::new());
        assert_eq!(sqs(json!({ "assume_role": "arn:aws:iam::1:role/r" })), Vec::<String>::new());

        // A key ID with no secret, or a mix of two variants, is not valid.
        let errs = sqs(json!({ "access_key_id": "AKIA" }));
        assert!(errs[0].starts_with("auth: must match one of:"), "{errs:?}");
        assert!(errs[0].contains("Access key (access_key_id, secret_access_key)"), "{errs:?}");
        assert!(!sqs(json!({ "access_key_id": "AKIA", "secret_access_key": "s", "credentials_file": "/c" })).is_empty());
    }

    #[test]
    fn secrets_are_redacted() {
        let redacted = redact(
            "aws_sqs",
            &options(json!({
                "queue_url": "https://sqs/q",
                "auth": { "access_key_id": "AKIA", "secret_access_key": "s3cret" }
            })),
        );
        assert_eq!(redacted["auth"]["secret_access_key"], REDACTED);
        assert_eq!(redacted["auth"]["access_key_id"], "AKIA");
        assert_eq!(redacted["queue_url"], "https://sqs/q");

        let kafka = redact(
            "kafka",
            &options(json!({ "sasl": { "enabled": true, "username": "u", "password": "p" } })),
        );
        assert_eq!(kafka["sasl"]["password"], REDACTED);
        assert_eq!(kafka["sasl"]["username"], "u");
    }

    #[test]
    fn the_vector_config_has_the_type_and_no_nulls() {
        let config = vector_config(
            "kafka",
            &options(json!({ "group_id": "g", "sasl": { "username": null, "enabled": false }, "x": null })),
        );
        assert_eq!(config, json!({ "type": "kafka", "group_id": "g", "sasl": { "enabled": false } }));
    }
}
