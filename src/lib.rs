//! # majik-signature
//!
//! Pure-Rust port of the TypeScript `@majikah/majik-signature`: hybrid post-quantum content
//! signing (Ed25519 + ML-DSA-87) for the Majikah ecosystem, built on majik_key.
//!
//! The Rust crate follows the same protocol and conceptual layers as the TypeScript
//! implementation, while using Rust-native ownership, synchronous reader APIs,
//! and Rust-specific modules for streaming, format handling, and secret cleanup.

#![forbid(unsafe_code)]

pub mod anchor;
#[cfg(feature = "cli")]
/// Reusable command-line entry point corresponding to TypeScript `src/cli.ts`.
pub mod cli;
#[cfg(feature = "cli")]
/// Internal CLI command implementations used by the `mjksig` binary.
pub mod cli_core;
/// Shared, version-neutral codecs, cryptographic primitives, validators, and utilities.
pub mod core;
/// Explicitly opt-in experimental APIs, kept outside the stable core namespace.
pub mod experimental;

/// Explicit V1/V2 signature protocol surfaces and shared operation contracts.
pub mod protocol;
/// Stable V2-first, version-dispatching signature facade. The module name is
/// intentionally distinct from the crate name for integration-test imports.
#[path = "majik_signature.rs"]
pub mod signature_api;
/// Developer-facing artifact inspection, migration, and manifest construction utilities.
pub mod utils;

// ── Version-neutral signature facade ─────────────────────────────────────────
pub use crate::signature_api::MajikSignature;
pub use crate::signature_api::MajikSignature as MajikSignatureFacade;
pub use crate::signature_api::{ExpectedSignerInput, MajikSignatureRecordInput, VerificationOutput};

// ── Stable utility entry point (TypeScript src/utils.ts) ──────────────────────
pub use crate::utils::*;

// ── Main class ──────────────────────────────────────────────────────────────
pub use crate::protocol::v1::handler::MajikSignatureV1;
pub use crate::protocol::v1::signature::MajikSignature as MajikSignatureV1Record;
pub use crate::protocol::v1::signature::{KeyOrPublicKeys, MajikSignatureRecordV1, SignatureLike};

// ── Types / errors / constants ──────────────────────────────────────────────
pub use crate::anchor::types::*;
pub use crate::core::cbor::types::*;
pub use crate::core::cbor::{
    decode_cbor, encode_cbor, envelope_from_cbor, envelope_to_cbor, signature_from_cbor, signature_to_cbor,
    CborError,
};
pub use crate::core::constants::*;
pub use crate::core::errors::*;
pub use crate::protocol::v1::types::*;

// ── Envelope / map / embed / order ──────────────────────────────────────────
pub use crate::core::embed::embedded_envelope_codec::{
    parse_embedded_envelope, serialize_embedded_envelope, EMBEDDED_CBOR_PREFIX,
};
pub use crate::core::embed::embedded_envelope_codec_v2::{
    parse_embedded_envelope_payload_v2, serialize_embedded_cbor_payload_v2, EmbeddedEnvelopePayloadV2,
};
pub use crate::core::embed::majik_embed::{MajikSignatureEmbed, MajikSignatureEmbedV1};
pub use crate::core::order::*;
pub use crate::experimental::stamp::core::types::{
    ImageMimeType, ImageSignOptions, ImageSignatureStub, ImageVerificationResult, VerificationLayer,
};
pub use crate::experimental::stamp::{ImageSignatureError, MajikImageSignature, StampResult};
pub use crate::protocol::v1::embed::{
    OrderOptions, ResolvePublicKeys, SealResult, SignAndEmbedOptions, SignAndEmbedResult,
    SignDetachedOptions, SignDetachedResult, VerifyFileOptions, VerifyRevisionsOptions,
};
pub use crate::protocol::v1::envelope::*;
pub use crate::protocol::v1::mjksmap::MajikSignatureMap;

// ── Protocol contracts ─────────────────────────────────────────────────────
pub use crate::protocol::{
    EnvelopeHandler, ProtocolExpectedSignerInput, ProtocolHandler, ProtocolSignInput, ProtocolVerifyInput,
    ProtocolVersion, SignatureProtocolVersion,
};

// ── Low-level utilities (opt-in) ────────────────────────────────────────────
pub use crate::core::hash::*;
pub use crate::core::payload::build_signature_attestation_bytes;
pub use crate::core::payload::{build_signing_payload, build_tsa_canonical_bytes, PayloadFields};
pub use crate::core::payload::{build_signing_payload_v2, PayloadFieldsV2};
pub use crate::core::session_context::{
    build_session_context_hash, build_session_context_hash_v2, MajikSessionSigningContext,
    MAJIK_SESSION_CONTEXT_V2_DOMAIN,
};
pub use crate::core::signature::{
    MajikSignatureHandler, SignatureAlgorithmInfo, SignatureHandlerRegistry, SignatureValidator,
    DEFAULT_SIGNATURE_ALGORITHMS,
};
pub use crate::core::validator::CoreSignatureValidator;
pub use crate::protocol::v1::validator::MajikSignatureValidator as MajikSignatureValidatorV1;
pub use crate::protocol::v2::*;

// ── Streaming content hashing (compatibility namespace) ─────────────────────
pub use crate::core::hash::streaming::*;
