//! Backward-compatible module path for the shared CBOR codec.
//!
//! The TypeScript-equivalent implementation lives in `cbor.rs`.

pub use super::cbor_impl::{decode_cbor, encode_cbor, CborError};
