//! Shared CBOR codecs and JSON-compatible-to-CBOR wire adapters.
//!
//! The wire adapter intentionally lives with the shared CBOR infrastructure,
//! matching the TypeScript SDK's `core/cbor/cbor-wire.ts`. Its current
//! signature/envelope model is V1; protocol-version-specific records remain
//! owned by their respective protocol modules.

#[path = "cbor.rs"]
mod cbor_impl;
/// V1-compatible conversion between logical JSON models and CBOR values.
pub mod cbor_wire;
/// Generic typed CBOR encoding and decoding helpers.
pub mod codec;
/// Strict deterministic-CBOR profile used by logical V3 protocol data.
pub mod deterministic;
/// Owned Rust structs representing the shared CBOR wire models.
pub mod types;

pub use cbor_impl::{decode_cbor, encode_cbor, CborError};
pub use cbor_wire::{envelope_from_cbor, envelope_to_cbor, signature_from_cbor, signature_to_cbor};
pub use types::*;
