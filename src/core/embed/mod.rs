//! Shared file-format embedding contracts, registries, and envelope transport codecs.

/// Canonical file-byte preparation and format-aware stripping helpers.
pub mod canonical;
/// Shared identifiers and names used by embedded file-format handlers.
pub mod constants;
/// V1-compatible transport codec for envelopes embedded in file metadata.
pub mod embedded_envelope_codec;
/// Strict V2 CBOR envelope transport parser and serializer.
pub mod embedded_envelope_codec_v2;
/// Strict V3 deterministic-CBOR envelope transport parser and serializer.
pub mod embedded_envelope_codec_v3;
/// Generic trailing-block fallback handler for formats without a native metadata container.
pub mod fallback;
/// Built-in format-specific embedding and extraction handlers.
pub mod handlers;
/// V1-backed Rust facade at the shared TypeScript embed namespace; V2 orchestration remains separate.
pub mod majik_embed;
/// Registry used to select a format handler from MIME type and file bytes.
pub mod registry;
/// Shared handler contracts for format-specific embedding and extraction.
pub mod types;
/// Binary and text helpers shared by embedded-format handlers.
pub mod utils;
/// Bounded ZIP read/write helpers used by Office and archive-based formats.
pub mod zipio;

pub use majik_embed::{MajikSignatureEmbed, MajikSignatureEmbedV1};

pub use embedded_envelope_codec::{
    parse_embedded_envelope, serialize_embedded_envelope, EMBEDDED_CBOR_PREFIX,
};
pub use embedded_envelope_codec_v2::{
    parse_embedded_envelope_payload_v2, serialize_embedded_cbor_payload_v2, EmbeddedEnvelopePayloadV2,
};
pub use embedded_envelope_codec_v3::{parse_embedded_envelope_v3, serialize_embedded_envelope_v3};
