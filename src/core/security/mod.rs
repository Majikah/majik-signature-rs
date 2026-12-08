//! Defensive helpers for validating untrusted protocol input.

pub mod untrusted_input;

pub use untrusted_input::{
    exceeds_utf8_byte_limit, get_own_data_property, is_dense_data_array, is_plain_data_record,
};
