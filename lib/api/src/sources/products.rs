//! The products that StrIEM knows: the software that logs come from.
//!
//! `products.json` is generated from `products/*.toml` by
//! `scripts/gen_products.py`, with each OCSF mapping inlined from the ocsf-vrl
//! repo. A product (Okta, AWS CloudTrail, ...) has one or more deliveries. A
//! delivery names a transport (a Vector source type in the
//! [catalog](super::catalog), or `http` for StrIEM's own HTTP input) and the
//! transport options that the product fixes (`preset`).
//!
//! A product's VRL is a template: a new source copies it, and the user can
//! change it. Changing a template later does not change saved sources.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use anyhow::{Result, anyhow, bail};
use serde::Deserialize;
use serde_json::{Map, Value};

/// The generated product catalog, as JSON.
const PRODUCTS_JSON: &str = include_str!("products.json");

/// The transport name of StrIEM's own HTTP input.
pub(crate) const HTTP_TRANSPORT: &str = "http";

#[derive(Deserialize)]
pub(crate) struct Products {
    // The UI reads these from the JSON; the tests read them here.
    #[cfg_attr(not(test), allow(dead_code))]
    pub categories: BTreeMap<String, String>,
    pub products: BTreeMap<String, Product>,
}

#[derive(Deserialize)]
pub(crate) struct Product {
    pub title: String,
    #[cfg_attr(not(test), allow(dead_code))]
    pub category: String,
    /// The Sigma logsource of the product's events.
    #[serde(default)]
    pub logsource: BTreeMap<String, String>,
    /// The VRL that maps the events to OCSF, if StrIEM has one.
    #[serde(default)]
    pub vrl: Option<String>,
    pub deliveries: Vec<Delivery>,
}

#[derive(Deserialize)]
pub(crate) struct Delivery {
    pub id: String,
    pub transport: String,
    /// The options to show in basic mode, as dotted paths.
    #[serde(default)]
    #[cfg_attr(not(test), allow(dead_code))]
    pub basic: Vec<String>,
    /// Fixed option values, by dotted path.
    #[serde(default)]
    pub preset: Map<String, Value>,
    /// VRL that runs on the raw events before the logsource tag.
    #[serde(default)]
    pub pre_vrl: Option<String>,
    /// The OCSF mapping for this delivery, when it differs from the product's.
    #[serde(default)]
    pub vrl: Option<String>,
}

impl Product {
    /// The OCSF mapping for events that come through `delivery`.
    pub fn vrl_for<'a>(&'a self, delivery: &'a Delivery) -> Option<&'a str> {
        delivery.vrl.as_deref().or(self.vrl.as_deref())
    }
}

/// Saved source types from before products. Each one is now this product and
/// delivery; see [`super::generic::migrate`]. The last field is the option
/// that the old source showed as its name.
pub(crate) const LEGACY: &[(&str, &str, &str, &str)] = &[
    ("okta", "okta", "api", "domain"),
    (
        "aws_cloudtrail",
        "aws_cloudtrail",
        "s3_sqs",
        "sqs.queue_url",
    ),
];

pub(crate) fn all() -> &'static Products {
    static PRODUCTS: OnceLock<Products> = OnceLock::new();
    PRODUCTS.get_or_init(|| serde_json::from_str(PRODUCTS_JSON).expect("products.json is valid"))
}

/// The products and their categories as JSON, for the UI.
pub(crate) fn json() -> Value {
    let full: Value = serde_json::from_str(PRODUCTS_JSON).unwrap_or_default();
    serde_json::json!({ "products": full["products"], "categories": full["categories"] })
}

pub(crate) fn product(id: &str) -> Option<&'static Product> {
    all().products.get(id)
}

/// Finds the product delivery for a source on `transport`. Without a delivery
/// id, it picks the product's only delivery on that transport.
pub(crate) fn resolve(
    transport: &str,
    product_id: &str,
    delivery_id: Option<&str>,
) -> Result<(&'static Product, &'static Delivery)> {
    let product = product(product_id).ok_or_else(|| anyhow!("unknown product '{product_id}'"))?;
    let delivery = match delivery_id {
        Some(id) => product
            .deliveries
            .iter()
            .find(|d| d.id == id)
            .ok_or_else(|| anyhow!("{} has no delivery '{id}'", product.title))?,
        None => {
            let mut on_transport = product
                .deliveries
                .iter()
                .filter(|d| d.transport == transport);
            match (on_transport.next(), on_transport.next()) {
                (Some(d), None) => d,
                (None, _) => bail!("{} cannot deliver through {transport}", product.title),
                (Some(_), Some(_)) => bail!(
                    "{} has several {transport} deliveries: give one",
                    product.title
                ),
            }
        }
    };
    if delivery.transport != transport {
        bail!(
            "the {} delivery '{}' uses {}, not {transport}",
            product.title,
            delivery.id,
            delivery.transport
        );
    }
    Ok((product, delivery))
}

/// Sets each preset value at its dotted path. A preset value overwrites any
/// value already at that path.
pub(crate) fn apply_preset(options: &mut Map<String, Value>, preset: &Map<String, Value>) {
    for (path, value) in preset {
        set_path(options, path, value.clone());
    }
}

fn set_path(options: &mut Map<String, Value>, path: &str, value: Value) {
    match path.split_once('.') {
        None => {
            options.insert(path.to_string(), value);
        }
        Some((head, rest)) => {
            let child = options
                .entry(head.to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if !child.is_object() {
                *child = Value::Object(Map::new());
            }
            if let Value::Object(map) = child {
                set_path(map, rest, value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::catalog;
    use super::*;
    use serde_json::json;

    #[test]
    fn every_delivery_fits_its_transport() {
        let all = all();
        assert!(all.products.len() >= 5, "{}", all.products.len());
        for (id, product) in &all.products {
            assert!(
                all.categories.contains_key(&product.category),
                "{id}: unknown category"
            );
            assert!(!product.deliveries.is_empty(), "{id} has no delivery");
            if let Some(vrl) = &product.vrl {
                assert!(!vrl.trim().is_empty(), "{id} has an empty VRL");
            }
            for d in &product.deliveries {
                let at = format!("{id}.{}", d.id);
                if d.transport == HTTP_TRANSPORT {
                    assert!(d.basic.is_empty() && d.preset.is_empty(), "{at}");
                    continue;
                }
                assert!(
                    catalog::spec(&d.transport).is_some(),
                    "{at}: {} is not in the catalog",
                    d.transport
                );
                for path in d.basic.iter().chain(d.preset.keys()) {
                    assert!(
                        catalog::has_option(&d.transport, path),
                        "{at}: no option {path}"
                    );
                }
                // The preset values have the right types: with them alone, the
                // only problems are the options that the user must still set.
                let mut options = Map::new();
                apply_preset(&mut options, &d.preset);
                let errors = catalog::validate(&d.transport, &options)
                    .err()
                    .unwrap_or_default();
                let wrong: Vec<_> = errors
                    .iter()
                    .filter(|e| !e.ends_with(": required"))
                    .collect();
                assert!(wrong.is_empty(), "{at}: {wrong:?}");
            }
        }
    }

    #[test]
    fn the_legacy_types_resolve() {
        for (_, id, delivery, _) in LEGACY {
            let p = product(id).unwrap();
            assert!(
                p.deliveries.iter().any(|d| d.id == *delivery),
                "{id} has no delivery {delivery}"
            );
        }
    }

    #[test]
    fn resolve_picks_the_delivery_and_checks_the_transport() {
        let (p, d) = resolve("aws_s3", "aws_cloudtrail", None).unwrap();
        assert_eq!(
            (p.title.as_str(), d.id.as_str()),
            ("AWS CloudTrail", "s3_sqs")
        );
        assert_eq!(
            resolve("aws_sqs", "aws_cloudtrail", Some("eventbridge_sqs"))
                .unwrap()
                .1
                .pre_vrl
                .as_deref(),
            Some(". = .detail")
        );
        assert!(resolve("kafka", "aws_cloudtrail", None).is_err());
        assert!(resolve("aws_sqs", "aws_cloudtrail", Some("s3_sqs")).is_err());
        assert!(resolve("aws_s3", "nope", None).is_err());
    }

    #[test]
    fn presets_set_nested_paths_and_win() {
        let mut options = json!({ "decoding": { "codec": "bytes" }, "x": 1 })
            .as_object()
            .unwrap()
            .clone();
        let preset =
            json!({ "decoding.codec": "json", "sasl.enabled": true, "compression": "auto" });
        apply_preset(&mut options, preset.as_object().unwrap());
        assert_eq!(
            Value::Object(options),
            json!({ "decoding": { "codec": "json" }, "sasl": { "enabled": true }, "compression": "auto", "x": 1 })
        );
    }
}
