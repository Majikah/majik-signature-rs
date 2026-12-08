//! Shared CBOR codecs and JSON-compatible-to-CBOR wire adapters.
//!
//! The wire adapter intentionally lives with the shared CBOR infrastructure,
//! matching the TypeScript SDK's `core/cbor/cbor-wire.ts`. Its current
//! signature/envelope model is V1; protocol-version-specific records remain
//! owned by their respective protocol modules.

pub mod cbor_wire;
pub mod codec;

pub use cbor_wire::{envelope_from_cbor, envelope_to_cbor, signature_from_cbor, signature_to_cbor};
pub use codec::{decode_cbor, encode_cbor, CborError};
