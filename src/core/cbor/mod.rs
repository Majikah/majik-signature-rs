//! Shared CBOR encoding and decoding primitives.
//!
//! The generic codec lives here; protocol-specific wire adapters live under
//! the versioned protocol folders alongside their corresponding wire types.

/// Generic CBOR value encoding/decoding with strict trailing-data checks.
pub mod codec;

pub use codec::{decode_cbor, encode_cbor, CborError};
