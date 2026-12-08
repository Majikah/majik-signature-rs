//! V1-specific protocol records, envelopes, manifest, embedding, and wire adapters.
//!
//! Shared cryptographic and serialization primitives are kept in `crate::core`.

pub mod cbor;
pub mod embed;
pub mod embedded_envelope_codec;
pub mod envelope;
pub mod errors;
pub mod handler;
pub mod mjksmap;
pub mod session;
pub mod signature;
pub mod types;
pub mod validator;

pub use cbor::{envelope_from_cbor, envelope_to_cbor, signature_from_cbor, signature_to_cbor};
pub use embed::MajikSignatureEmbed;
pub use envelope::MajikSignatureEnvelope;
pub use handler::MajikSignatureV1;
pub use mjksmap::MajikSignatureMap;
pub use signature::{MajikSignature, MajikSignatureRecordV1};
pub use types::*;
pub use validator::MajikSignatureValidator;
