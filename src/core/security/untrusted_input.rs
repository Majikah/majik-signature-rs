//! Safe shape and size checks for values already parsed into `serde_json::Value`.
//!
//! Unlike JavaScript objects, Rust's JSON value model cannot contain accessors,
//! custom prototypes, sparse arrays, symbols, or Proxy traps. Those invariants
//! are guaranteed by the parser and value type, so these helpers expose the
//! equivalent checks needed by protocol code without pretending to inspect
//! JavaScript runtime object semantics.

use serde_json::Value;

/// Return true when the value is a JSON object suitable for record parsing.
///
/// A `serde_json::Value::Object` contains only owned string keys and JSON data
/// values; it cannot contain accessors or a custom prototype.
pub fn is_plain_data_record(value: &Value) -> bool {
    value.is_object()
}

/// Return true when a JSON array is dense and does not exceed `max_length`.
///
/// JSON arrays parsed by serde are inherently dense, so only the configured
/// bound needs checking after the type check.
pub fn is_dense_data_array(value: &Value, max_length: usize) -> bool {
    value.as_array().is_some_and(|items| items.len() <= max_length)
}

/// Return a JSON object's own property without invoking user-defined code.
pub fn get_own_data_property<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value.as_object()?.get(key)
}

/// Check UTF-8 byte length without allocating a second copy of the input.
pub fn exceeds_utf8_byte_limit(value: &str, max_bytes: usize) -> bool {
    value.len() > max_bytes
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn validates_plain_records_and_arrays() {
        assert!(is_plain_data_record(&json!({"version": 1})));
        assert!(!is_plain_data_record(&json!([1, 2, 3])));
        assert!(is_dense_data_array(&json!([1, 2, 3]), 3));
        assert!(!is_dense_data_array(&json!([1, 2, 3]), 2));
    }

    #[test]
    fn reads_only_existing_object_properties() {
        let value = json!({"version": 2});
        assert_eq!(get_own_data_property(&value, "version"), Some(&json!(2)));
        assert_eq!(get_own_data_property(&value, "missing"), None);
        assert_eq!(get_own_data_property(&json!([]), "version"), None);
    }

    #[test]
    fn checks_utf8_size_in_bytes() {
        assert!(!exceeds_utf8_byte_limit("abc", 3));
        assert!(exceeds_utf8_byte_limit("é", 1));
        assert!(!exceeds_utf8_byte_limit("é", 2));
    }

    #[test]
    fn treats_prototype_named_keys_as_ordinary_json_data() {
        let value = json!({
            "__proto__": {"polluted": true},
            "constructor": "protocol-data",
            "toString": "also-protocol-data"
        });

        assert!(is_plain_data_record(&value));
        assert_eq!(
            get_own_data_property(&value, "__proto__"),
            Some(&json!({"polluted": true}))
        );
        assert_eq!(
            get_own_data_property(&value, "constructor"),
            Some(&json!("protocol-data"))
        );
        assert_eq!(
            get_own_data_property(&value, "toString"),
            Some(&json!("also-protocol-data"))
        );
        // Unlike JavaScript prototype lookup, absent names are never inherited.
        assert_eq!(get_own_data_property(&value, "hasOwnProperty"), None);
    }

    #[test]
    fn checks_utf8_limits_at_exact_multibyte_boundaries() {
        let value = "aé🦀"; // 1 + 2 + 4 UTF-8 bytes.
        assert!(!exceeds_utf8_byte_limit(value, 7));
        assert!(exceeds_utf8_byte_limit(value, 6));
        assert!(exceeds_utf8_byte_limit(value, 0));
    }

    #[test]
    fn relies_on_json_parser_for_dense_array_and_nesting_invariants() {
        let dense: Value = serde_json::from_str(r#"[null, 0, false]"#).unwrap();
        assert!(is_dense_data_array(&dense, 3));
        assert!(!is_dense_data_array(&dense, 2));

        let deeply_nested = format!("{}0{}", "[".repeat(256), "]".repeat(256));
        assert!(
            serde_json::from_str::<Value>(&deeply_nested).is_err(),
            "the default serde_json parser depth limit must reject excessive nesting"
        );
    }

}
