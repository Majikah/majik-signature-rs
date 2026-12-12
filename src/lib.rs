//! # majik-signature
//!
//! Pure-Rust SDK for versioned, algorithm-agile content signing and verification.
//!
//! The crate-root [`MajikSignature`] facade uses protocol V2 for new signing
//! operations. Its default signature profile is hybrid Ed25519 + ML-DSA-87;
//! applications may select other registered signature algorithms and hash
//! algorithms. Explicit V1 APIs remain available for legacy compatibility.
//!
//! # Quick start
//!
//! The following example signs bytes and verifies them against public keys
//! supplied independently of the signature record:
//!
//! ```no_run
//! use majik_key::{MajikKey, MajikKeyCreateOptions, MnemonicLanguage};
//! use majik_signature::MajikSignature;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mnemonic = MajikKey::generate_mnemonic(128, MnemonicLanguage::default())?;
//! let key = MajikKey::create(
//!     &mnemonic,
//!     "<your-passphrase>",
//!     Some("example signer"),
//!     &MajikKeyCreateOptions::default(),
//! )?;
//!
//! let content = b"hello, Majik Signature";
//! let signature = MajikSignature::sign(content, &key, None)?;
//! let expected_signer = MajikSignature::expected_signer_from_key(&key)?;
//! let result = signature.verify(content, &expected_signer, None)?;
//! assert!(result.valid);
//! # Ok(())
//! # }
//! ```
//!
//! # Protocol versions
//!
//! - [`protocol::v2`] contains the current algorithm-agile protocol and wire
//!   models used by the root facade.
//! - [`protocol::v1`] contains the legacy fixed-profile APIs for compatibility.
//! - [`core::hash`] exposes typed hash values, registries, and streaming hash
//!   primitives.
//! - [`utils`] contains artifact inspection, migration, and MJKSMAP helpers.
//!
//! The crate uses Rust ownership and synchronous `Read`-based APIs. Secret
//! material is handled through the underlying `majik-key` types and zeroizing
//! wrappers where applicable. See the repository's `API_REFERENCE.md` for
//! workflow-oriented guidance and docs.rs for the full item-level API.

#![forbid(unsafe_code)]

/// External chain-anchor metadata models and validation helpers.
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
pub use crate::signature_api::{
    ExpectedCompactSignerInput, ExpectedSignerInput, MajikCompactSignatureInput, MajikSignatureRecordInput,
    VerificationOutput,
};

// ── Stable utility entry point (TypeScript src/utils.ts) ──────────────────────
pub use crate::utils::{
    create_majik_signature_map_entry_v2, create_majik_signature_map_entry_v2_from_reader,
    create_majik_signature_map_v2, create_mjks_map_entry_v1, create_mjks_map_entry_v2,
    create_mjks_map_entry_v2_from_reader, create_mjks_map_v1, create_mjks_map_v2, inspect_majik_artifact,
    inspect_majik_artifact_input, inspect_majik_artifact_json, migrate_envelope_v1_to_v2,
    migrate_mjksig_v1_to_v2, migrate_mjksmap_json_v1_to_v2, migrate_mjksmap_v1_to_v2,
    migrate_signature_v1_to_v2, migrate_to_latest, migrate_to_latest_bytes, migrate_to_latest_json,
    normalize_signature_v2, reencode_mjksig_to_cbor, reencode_mjksmap_to_cbor, ContainerReencodeResult,
    MajikArtifactEncoding, MajikArtifactInput, MajikArtifactInspection, MajikArtifactKind,
    MajikArtifactValidation, MigratedMajikArtifact, MigrationInput,
};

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
    EnvelopeHandler, ProtocolExpectedSignerInput, ProtocolFileDetachedSignInput,
    ProtocolFileDetachedVerifyInput, ProtocolFileHandler, ProtocolFileInput, ProtocolFileSignInput,
    ProtocolFileVerifyInput, ProtocolHandler, ProtocolPublicKeysInput, ProtocolSealFileInput,
    ProtocolSealFileOptionsV1, ProtocolSealFileOptionsV2, ProtocolSignInput, ProtocolSignSessionFileInput,
    ProtocolSignStreamInput, ProtocolSignTsaInput, ProtocolSignTsaOptionsV1, ProtocolVerifyInput,
    ProtocolVerifySessionFileInput, ProtocolVerifyStreamInput, ProtocolVersion, SignatureProtocolVersion,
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
pub use crate::protocol::v1::validator::MajikSignatureValidator;
pub use crate::protocol::v1::validator::MajikSignatureValidator as MajikSignatureValidatorV1;
pub use crate::protocol::v2::validator::MajikSignatureValidator as MajikSignatureValidatorV2;
pub use crate::protocol::v2::{
    BatchFileInputV2, BatchSignFailureV2, BatchSignModeV2, BatchSignOptionsV2, BatchSignResultV2,
    BatchStreamingOptionsV2, BatchStreamingProgressV2, BatchStreamingVerifyOptionsV2, BatchVerifyInputV2,
    BatchVerifyOptionsV2, BatchVerifySummaryV2, EnvelopeAlgorithmRuleV2, EnvelopeInputV2,
    EnvelopePolicyDataV2, EnvelopePolicyOptionsV2, EnvelopePolicyV2, EnvelopeSignerRuleV2, ExpectedSignerV2,
    AllowlistCheckResultV2, BatchFileInputV2, BatchSignFailureV2, BatchSignModeV2, BatchSignOptionsV2,
    BatchSignResultV2, BatchStreamingOptionsV2, BatchStreamingProgressV2, BatchStreamingVerifyOptionsV2,
    BatchVerifyInputV2, BatchVerifyOptionsV2, BatchVerifySummaryV2, CanSignResultV2, ChainAnchorV2,
    EnvelopeAlgorithmRuleV2, EnvelopeInfoV2, EnvelopeInputV2, EnvelopePolicyDataV2, EnvelopePolicyOptionsV2,
    EnvelopePolicyV2, EnvelopeSignerRuleV2, ExpectedSignerV2, FileChainVerificationV2,
    FileSignatureVerificationV2, FileVerificationV2, FileVerifyResultV2, FileVerifyStatusV2,
    MajikSignatureBatchV2, MajikSignatureCompactV2JSON, MajikSignatureEmbedV2, MajikSignatureEnvelopeV2,
    MajikSignatureMapV2, MajikSignatureRecordV2, MajikSignatureSessionV2, MajikSignatureV2,
    MajikSignatureV2JSON, MjksMapEntryV2, MjksMapV2EnvelopeEntry, MjksMapV2FindResult,
    MjksMapV2HashPayload, MjksMapV2Input, MjksMapV2JSON, MjksMapV2ResolveResult,
    MjksMapV2ResolveStatus, OrderViolationV2, PolicyIntegrityV2, RevisionCheckResultV2,
    RevisionCheckStatusV2, RevisionCommitmentResultV2, RevisionSetVerificationV2, SealInfoV2,
    SeparateSignatureV2, SessionFileSignResultV2, SessionVerificationResultV2,
    SignatoriesFilterV2, SignatoriesResultV2, SignatoryInfoV2, SignFileDetachedV2Result,
    SignFileV2Options, SignFileV2Result, SignOptionsV2, SignatureEntry, SignatureOrderResultV2,
    SignerKeyEntry, SignerOrderStatusV2, SoftTieWarningV2, StreamingBatchFileInputV2,
    StreamingBatchVerifyInputV2, TimestampSourceV2, V2HashAlgorithm, VerificationKeySourceV2,
    VerificationResultV2, VerifyFileOrderV2Options, VerifyFileRevisionsV2Options, VerifyFileV2Options,
};

// ── Streaming content hashing (compatibility namespace) ─────────────────────
pub use crate::core::hash::streaming::*;
