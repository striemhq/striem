//! An [`Event`] view that pairs a log payload with a [`LogSource`] taken from
//! elsewhere.
//!
//! In StrIEM, an event's **body** (the raw vendor log) and its **logsource**
//! are stored separately: the body in `Event.data`, the logsource in
//! `Event.metadata["logsource"]`. rsigma instead gets the logsource through an
//! [`ExtractLogSource`](rsigma_eval::ExtractLogSource) extractor run on the
//! event it evaluates, and that extractor is the only way to turn on
//! conflict-based (`logsource_compatible`) pruning. `Event::data` alone has no
//! `product`, `service`, or other logsource fields.
//!
//! [`LogSourceEvent`] bridges the two. The extractor reads the attached
//! `LogSource` (through `logsource_dim`), and **every other operation sees only
//! the log data**: field lookups, keyword search, the bloom pre-filter,
//! timestamp extraction, and `to_json()` (used for correlation storage and
//! `include_event`). Keeping the logsource out of matching means a `|keyword`
//! rule can't fire by accident on a logsource value such as `"windows"`.

use std::borrow::Cow;

use rsigma_eval::event::{Event, EventValue, JsonEvent};
use rsigma_parser::LogSource;
use serde_json::Value;

/// The reserved field-path prefix for the logsource namespace
/// (`__rsigma_ls.product` and so on). No real Sigma rule uses it, so it can't
/// collide with a real field. Field lookups under it are currently disabled in
/// `get_field`, so logsource values never reach detection matching.
pub const LS_PREFIX: &str = "__rsigma_ls.";

/// A log-data event with its associated [`LogSource`]
pub struct LogSourceEvent<'a> {
    data: JsonEvent<'a>,
    logsource: LogSource,
}

impl<'a> LogSourceEvent<'a> {
    /// Joins a borrowed data payload with the logsource from the metadata.
    pub fn new(data: &'a Value, logsource: LogSource) -> Self {
        Self {
            data: JsonEvent::borrow(data),
            logsource,
        }
    }

    /// Gets a reserved-namespace dimension (the part after [`LS_PREFIX`]) from
    /// the given logsource. `product`, `service`, and `category` use the
    /// standard fields. Any other name reads a custom dimension.
    pub(crate) fn logsource_dim(&self, dim: &str) -> Option<&str> {
        match dim {
            "product" => self.logsource.product.as_deref(),
            "service" => self.logsource.service.as_deref(),
            "category" => self.logsource.category.as_deref(),
            other => self.logsource.custom.get(other).map(String::as_str),
        }
    }
}

impl Event for LogSourceEvent<'_> {
    fn get_field(&self, path: &str) -> Option<EventValue<'_>> {
        /*if let Some(dim) = path.strip_prefix(LS_PREFIX) {
            return self
                .logsource_dim(dim)
                .map(|v| EventValue::Str(Cow::Borrowed(v)));
        }*/
        self.data.get_field(path)
    }

    fn any_string_value(&self, pred: &dyn Fn(&str) -> bool) -> bool {
        // Search only the data, so a keyword rule can't match the logsource.
        self.data.any_string_value(pred)
    }

    fn all_string_values(&self) -> Vec<Cow<'_, str>> {
        self.data.all_string_values()
    }

    fn to_json(&self) -> Value {
        // Correlation storage and `include_event` get only the log body,
        // without the logsource fields.
        self.data.to_json()
    }

    fn field_keys(&self) -> Vec<Cow<'_, str>> {
        self.data.field_keys()
    }
}

/// Parses the logsource in an event's metadata into a [`LogSource`].
///
/// StrIEM keeps it at `metadata["logsource"]` as an object, for example
/// `{"product": "windows", "service": "sysmon"}`. An absent or malformed entry
/// yields an empty logsource, which the engine treats as fail-open: every rule
/// can run.
pub fn logsource_from_metadata(
    metadata: &std::collections::HashMap<String, Value>,
) -> LogSource {
    // `rsigma_parser::LogSource` implements only `Serialize`, so build it by
    // hand from the metadata object. Standard keys map to their fields; any
    // other string key becomes a custom dimension (matching the
    // `#[serde(flatten)]` shape).
    let Some(obj) = metadata.get("logsource").and_then(Value::as_object) else {
        return LogSource::default();
    };

    let mut logsource = LogSource::default();
    for (key, value) in obj {
        let Some(s) = value.as_str() else { continue };
        let s = s.to_string();
        match key.as_str() {
            "product" => logsource.product = Some(s),
            "service" => logsource.service = Some(s),
            "category" => logsource.category = Some(s),
            "definition" => logsource.definition = Some(s),
            other => {
                logsource.custom.insert(other.to_string(), s);
            }
        }
    }
    logsource
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ls(product: Option<&str>, service: Option<&str>) -> LogSource {
        LogSource {
            product: product.map(str::to_string),
            service: service.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn logsource_is_read_by_dimension_not_by_field_path() {
        let data = json!({ "EventID": 1 });
        let ev = LogSourceEvent::new(&data, ls(Some("windows"), Some("sysmon")));
        // The extractor reads the logsource through `logsource_dim`.
        assert_eq!(ev.logsource_dim("product"), Some("windows"));
        assert_eq!(ev.logsource_dim("service"), Some("sysmon"));
        assert_eq!(ev.logsource_dim("category"), None);
        // The logsource is not a field of the event, so a rule cannot match it.
        assert!(ev.get_field("__rsigma_ls.product").is_none());
    }

    #[test]
    fn data_fields_delegate_and_logsource_is_invisible() {
        let data = json!({ "EventID": 1, "CommandLine": "whoami" });
        let ev = LogSourceEvent::new(&data, ls(Some("windows"), None));

        // A real data field resolves.
        assert_eq!(ev.get_field("CommandLine").unwrap().as_str().as_deref(), Some("whoami"));
        // Keyword search sees the data, but not the logsource value "windows".
        assert!(ev.any_string_value(&|s| s == "whoami"));
        assert!(!ev.any_string_value(&|s| s == "windows"));
        // The serialization is the data only.
        assert_eq!(ev.to_json(), data);
    }

    #[test]
    fn metadata_parses_into_logsource() {
        let mut meta = std::collections::HashMap::new();
        meta.insert("logsource".to_string(), json!({"product": "linux", "category": "auth"}));
        let ls = logsource_from_metadata(&meta);
        assert_eq!(ls.product.as_deref(), Some("linux"));
        assert_eq!(ls.category.as_deref(), Some("auth"));
        assert_eq!(ls.service, None);
    }

    #[test]
    fn absent_metadata_is_empty_logsource() {
        let meta = std::collections::HashMap::new();
        let ls = logsource_from_metadata(&meta);
        assert_eq!(ls.product, None);
        assert_eq!(ls.service, None);
        assert_eq!(ls.category, None);
    }
}
