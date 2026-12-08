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
}
