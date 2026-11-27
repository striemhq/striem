//! The sink products that StrIEM knows: the services that events and alerts
//! go to (Slack, Splunk, an S3 archive, ...).
//!
//! `products.json` is generated from `products/sinks/*.toml` by
//! `scripts/gen_products.py --kind sinks`. As with [source
//! products](crate::sources::products), a product has deliveries, and each
//! delivery names a transport (a Vector sink type in the
//! [catalog](super::catalog)), the options it fixes (`preset`) and the ones to
//! show in basic mode (`basic`).
//!
//! A delivery's VRL formats each event before the sink (for example a Slack
//! message from an alert). It can refer to `params` as `{{name}}`; see
//! [`render_vrl`]. Like a source product's mapping, it is a template that a new
//! sink copies.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use anyhow::{Result, anyhow, bail};
use serde::Deserialize;
use serde_json::{Map, Value};

use super::SinkCategory;

/// The generated product catalog, as JSON.
const PRODUCTS_JSON: &str = include_str!("products.json");

#[derive(Deserialize)]
pub(crate) struct Products {
    // The UI reads these from the JSON; the tests read them here.
    #[cfg_attr(not(test), allow(dead_code))]
    pub categories: BTreeMap<String, String>,
    pub products: BTreeMap<String, Product>,
}

#[derive(Deserialize, Debug)]
pub(crate) struct Product {
    pub title: String,
    /// `destination` or `notification`.
    pub category: String,
    /// The VRL that formats each event, when the deliveries share one.
    #[serde(default)]
    pub vrl: Option<String>,
    pub deliveries: Vec<Delivery>,
}

#[derive(Deserialize, Debug)]
pub(crate) struct Delivery {
    pub id: String,
    pub transport: String,
    #[serde(default)]
    #[cfg_attr(not(test), allow(dead_code))]
    pub basic: Vec<String>,
    #[serde(default)]
    pub preset: Map<String, Value>,
    #[serde(default)]
    pub vrl: Option<String>,
    #[serde(default)]
    pub params: Vec<Param>,
}

/// A value for a `{{name}}` placeholder in a delivery's VRL.
#[derive(Deserialize, Debug)]
pub(crate) struct Param {
    pub name: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub default: Option<String>,
}

impl Product {
    pub fn vrl_for<'a>(&'a self, delivery: &'a Delivery) -> Option<&'a str> {
        delivery.vrl.as_deref().or(self.vrl.as_deref())
    }

    pub fn category(&self) -> Option<SinkCategory> {
        match self.category.as_str() {
            "destination" => Some(SinkCategory::Destination),
            "notification" => Some(SinkCategory::Notification),
            _ => None,
        }
    }
}

/// Saved sink types from before products: (saved type, product, delivery).
/// See [`super::generic::migrate`].
pub(crate) const LEGACY: &[(&str, &str, &str)] = &[
    ("aws_s3", "aws_s3", "s3"),
    ("slack", "slack", "bot"),
    ("email", "email", "http_api"),
    ("webhook", "webhook", "http"),
];

pub(crate) fn all() -> &'static Products {
    static PRODUCTS: OnceLock<Products> = OnceLock::new();
    PRODUCTS
        .get_or_init(|| serde_json::from_str(PRODUCTS_JSON).expect("sinks/products.json is valid"))
}

/// The products in `category` and the category names, as JSON, for the UI.
pub(crate) fn json(category: SinkCategory) -> Value {
    let full: Value = serde_json::from_str(PRODUCTS_JSON).unwrap_or_default();
    let products: Map<String, Value> = full["products"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(id, _)| product(id).and_then(Product::category) == Some(category))
        .map(|(id, p)| (id.clone(), p.clone()))
        .collect();
    serde_json::json!({ "products": products, "categories": full["categories"] })
}

pub(crate) fn product(id: &str) -> Option<&'static Product> {
    all().products.get(id)
}

/// Finds a product's delivery for a sink of the type `transport`, as
/// [`crate::sources::products::resolve`] does for sources. The product must be
/// in `category`.
pub(crate) fn resolve(
    category: SinkCategory,
    transport: &str,
    product_id: &str,
    delivery_id: Option<&str>,
) -> Result<(&'static Product, &'static Delivery)> {
    let product = product(product_id).ok_or_else(|| anyhow!("unknown product '{product_id}'"))?;
    if product.category() != Some(category) {
        bail!(
            "{} is a {}, not a {}",
            product.title,
            product.category,
            category.name()
        );
    }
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
                (None, _) => bail!("{} cannot be reached through {transport}", product.title),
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

/// Replaces each `{{name}}` in `vrl` with `params[name]` as a VRL string
/// literal. Returns an error for a name with no value. Doubles each `$`,
/// because Vector reads `$NAME` in its config as an environment variable.
pub(crate) fn render_vrl(vrl: &str, params: &BTreeMap<String, String>) -> Result<String> {
    let mut out = String::with_capacity(vrl.len());
    let mut rest = vrl;
    while let Some(start) = rest.find("{{") {
        let Some(len) = rest[start..].find("}}") else {
            break;
        };
        let name = rest[start + 2..start + len].trim();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            out.push_str(&rest[..start + 2]);
            rest = &rest[start + 2..];
            continue;
        }
        let value = params
            .get(name)
            .ok_or_else(|| anyhow!("the VRL names {{{{{name}}}}}, which has no value"))?;
        out.push_str(&rest[..start]);
        out.push_str(&vrl_string(value));
        rest = &rest[start + len + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// A VRL string literal of `value`.
fn vrl_string(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '$' => out.push_str("$$"),
            '{' => out.push_str("\\{"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::super::catalog;
    use super::*;

    #[test]
    fn every_delivery_fits_its_transport() {
        let all = all();
        assert!(all.products.len() >= 8, "{}", all.products.len());
        for (id, product) in &all.products {
            assert!(product.category().is_some(), "{id}: unknown category");
            assert!(all.categories.contains_key(&product.category), "{id}");
            for d in &product.deliveries {
                let at = format!("{id}.{}", d.id);
                assert!(catalog::spec(&d.transport).is_some(), "{at}");
                for path in d.basic.iter().chain(d.preset.keys()) {
                    assert!(catalog::has_option(&d.transport, path), "{at}: {path}");
                }
            }
        }
        for (legacy, product_id, delivery) in LEGACY {
            let p = product(product_id).unwrap_or_else(|| panic!("{legacy}"));
            assert!(p.deliveries.iter().any(|d| d.id == *delivery), "{legacy}");
        }
    }

    #[test]
    fn a_product_resolves_only_in_its_category() {
        let (_, d) = resolve(SinkCategory::Notification, "http", "slack", Some("bot")).unwrap();
        assert_eq!(d.params[0].name, "channel");
        let err = resolve(SinkCategory::Notification, "http", "slack", None).unwrap_err();
        assert!(err.to_string().contains("several"), "{err}");
        let err = resolve(SinkCategory::Destination, "http", "slack", Some("bot")).unwrap_err();
        assert!(err.to_string().contains("notification"), "{err}");
        let err = resolve(SinkCategory::Destination, "kafka", "aws_s3", None).unwrap_err();
        assert!(err.to_string().contains("kafka"), "{err}");
    }

    #[test]
    fn params_render_as_escaped_vrl_strings() {
        let params = BTreeMap::from([("channel".to_string(), "#a\"b$HOME{x}".to_string())]);
        let vrl = render_vrl(
            ". = { \"channel\": {{channel}}, \"n\": {{ channel }} }",
            &params,
        )
        .unwrap();
        assert_eq!(
            vrl,
            r##". = { "channel": "#a\"b$$HOME\{x}", "n": "#a\"b$$HOME\{x}" }"##
        );
        assert!(render_vrl("{{missing}}", &params).is_err());
        // Not a placeholder: left as it is.
        assert_eq!(
            render_vrl("x = \"{{ }}\"", &params).unwrap(),
            "x = \"{{ }}\""
        );
    }
}
