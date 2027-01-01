//! # majik-signature
//!
//! Pure-Rust SDK for versioned, algorithm-agile content signing and verification.
//!
//! The crate-root [`MajikSignature`] facade uses logical protocol V3 for new
//! signing and verification workflows. V3 adds deterministic-CBOR records,
//! issuer-authenticated envelope policy, sequential signature commitments,
//! caller-controlled trust, authenticated snapshot seals and request-bound TSA
//! evidence. Explicit V1 and V2 APIs remain available through their versioned
//! modules and the `MajikSignatureV2Facade` compatibility alias.
//!
//! # Quick start
//!
//! The following example signs bytes and verifies them against public keys
//! supplied independently of the signature record:
//!
//! ```no_run
//! use majik_key::{MajikKey, MajikKeyCreateOptions, MnemonicLanguage};
//! use majik_signature::{CreateEnvelopeV3Options, MajikSignature, VerifyEnvelopeOptionsV3};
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
//! let envelope = MajikSignature::create_issuer_envelope(
//!     content, &key, &CreateEnvelopeV3Options::default(),
//! )?;
//! let expected = MajikSignature::expected_signer_from_key(&key)?;
//! let result = MajikSignature::verify_envelope(
//!     &envelope,
//!     &VerifyEnvelopeOptionsV3 {
//!         content: Some(content.to_vec()),
//!         expected_signers: vec![expected],
//!         require_trusted_signers: Some(true),
//!         ..Default::default()
//!     },
//! )?;
//! assert!(result.valid);
//! # Ok(())
//! # }
//! ```
//!
//! # Protocol versions
//!
//! - [`protocol::v3`] is the default deterministic-CBOR issuer-policy and authenticated-chain protocol.
//! - [`protocol::v2`] contains the earlier algorithm-agile protocol and compatibility APIs.
//! - [`protocol::v1`] contains the historical fixed-profile APIs.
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
/// V3-default facade and explicit V1/V2 compatibility namespaces.
pub mod facade;

/// Explicit V1/V2 signature protocol surfaces and shared operation contracts.
pub mod protocol;
/// Stable V2-first, version-dispatching signature facade. The module name is
/// intentionally distinct from the crate name for integration-test imports.
#[path = "majik_signature.rs"]
pub mod signature_api;
/// Developer-facing artifact inspection, migration, and manifest construction utilities.
pub mod utils;

// ── Version-neutral signature facade ─────────────────────────────────────────
/// Explicit V2-first dispatcher retained for applications migrating from the previous root facade.
pub use crate::signature_api::MajikSignature as MajikSignatureV2Facade;
/// Legacy alias for the V2-first compatibility dispatcher.
pub use crate::signature_api::MajikSignature as MajikSignatureFacade;
pub use crate::signature_api::{
    CommitmentVerificationOutput, DigestVerificationOutput, ExpectedCompactSignerInput, ExpectedSignerInput,
    MajikCompactSignatureInput, MajikSignatureRecordInput, SignatureDigestInput, VerificationOutput,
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
pub use crate::core::algorithm_policy::{
    evaluate_signature_algorithm_policy, SignatureAlgorithmLifecycleStatus, SignatureAlgorithmOperation,
    SignatureAlgorithmPolicyEvaluation, SignatureAlgorithmPolicyProvider, SignatureAlgorithmPolicyRequest,
    SignatureAlgorithmPolicyResolution,
};
pub use crate::core::cbor::types::*;
pub use crate::core::cbor::{
    decode_cbor, encode_cbor, envelope_from_cbor, envelope_to_cbor, signature_from_cbor, signature_to_cbor,
    CborError,
};
pub use crate::core::constants::*;
pub use crate::core::errors::*;
pub use crate::core::trust::{
    evaluate_signer_trust, evaluate_signer_trust_with_trusted_time, resolve_signer_trust,
    IdentityTrustStatus, TrustEvaluation, TrustEvaluationContext, TrustEvaluationStatus, TrustKeyEvaluation,
    TrustProvider, TrustProviderRequest, TrustPurpose, TrustReasonCode, TrustTimeDecision,
    TrustedKeyResolution, TrustedKeyStatus, TrustedSignerResolution,
};
pub use crate::protocol::v1::types::*;
pub use crate::protocol::v3::anchor::{
    build_chain_anchor_request_payload_v3, create_chain_anchor_request_v3, expected_sealer_participant_v3,
    verify_chain_anchor_evidence_v3, ChainAnchorEvidenceV3, ChainAnchorRequestV3, ChainAnchorVerificationV3,
    ChainEvidenceResultV3, MAJIK_CHAIN_ANCHOR_REQUEST_V3_DOMAIN,
};
pub use crate::protocol::v3::batch::{
    create_mjksmap_batch_v3, verify_mjksmap_batch_v3, MjksMapBatchEntryVerificationV3, MjksMapBatchInputV3,
    MjksMapBatchLimitsV3, MjksMapBatchVerificationV3,
};

pub use crate::protocol::v3::embed::{
    EnvelopeInputV3, FileVerificationV3, MajikSignatureEmbedV3, SignFileDetachedV3Result, SignFileV3Options,
    SignFileV3Result, VerifyFileV3Options,
};
pub use crate::protocol::v3::envelope::{
    build_envelope_seal_payload_v3, build_envelope_snapshot_payload_v3, MajikSignatureEnvelopeV3,
    MAJIK_ENVELOPE_SEAL_V3_DOMAIN, MAJIK_ENVELOPE_SNAPSHOT_V3_DOMAIN, V3_ENVELOPE_SEAL_CONTENT_TYPE,
};
pub use crate::protocol::v3::handler::{CoSignV3Options, CreateEnvelopeV3Options, MajikSignatureV3};
pub use crate::protocol::v3::migration::{
    preserve_legacy_artifact_for_v3, verify_legacy_artifact_evidence_v3, LegacyArtifactEncodingV3,
    LegacyArtifactEvidenceV3, LegacyMigrationVerificationV3, LegacySourceVersionV3,
    PreserveLegacyArtifactOptionsV3, MAJIK_LEGACY_PRESERVATION_V3_DOMAIN,
};
pub use crate::protocol::v3::mjksmap::{
    build_mjksmap_root_payload_v3, normalize_mjksmap_path_v3, CreateMjksMapV3Options, MjksMapEntryV3,
    MjksMapEntryVerificationV3, MjksMapFileV3, MjksMapResolveResultV3, MjksMapResolveStatusV3, MjksMapV3,
    MjksMapV3JSON, MjksMapVerificationV3, MAJIK_MJKSMAP_V3_DOMAIN, MJKSMAP_V3_CONTENT_TYPE,
    MJKSMAP_V3_ROOT_HASH_ALGORITHM,
};
pub use crate::protocol::v3::order::{
    build_signing_order_payload_v3, MajikSignatureOrderV3, SigningOrderVerificationV3,
    MAJIK_SIGNATURE_ORDER_V3_DOMAIN,
};
pub use crate::protocol::v3::policy::{
    assert_signer_authorized_v3, build_envelope_policy_payload_v3, canonicalize_envelope_policy_v3,
    evaluate_policy_requirements_v3, hash_envelope_policy_v3, PolicyEvaluationOptionsV3,
    MAJIK_ENVELOPE_POLICY_V3_DOMAIN,
};
pub use crate::protocol::v3::revisions::{
    build_revision_descriptor_payload_v3, RevisionChainV3, RevisionDescriptorV3, MAJIK_REVISION_V3_DOMAIN,
};
pub use crate::protocol::v3::session::{
    build_signroom_context_payload_v3, hash_signroom_context_v3, SignRoomParticipantContextV3,
    SignRoomSessionV3, MAJIK_SIGNROOM_SESSION_V3_DOMAIN,
};
pub use crate::protocol::v3::tsa::{
    build_signature_attestation_payload_v3, build_timestamp_policy_payload_v3, build_tsa_canonical_bytes_v3,
    MAJIK_SIGNATURE_ATTESTATION_V3_DOMAIN, MAJIK_TSA_POLICY_V3_DOMAIN, MAJIK_TSA_V3_DOMAIN,
};
pub use crate::protocol::v3::types::{
    EnvelopeAlgorithmRuleV3, EnvelopePolicyOptionsV3, EnvelopePolicyV3, EnvelopeQuorumV3, EnvelopeSealV3,
    EnvelopeSignatureResultV3, EnvelopeSignerRuleV3, EnvelopeVerificationV3, ExpectedSignerV3,
    MajikSignatureCompactV3JSON, MajikSignatureV3JSON, MajikTSAPayloadV3, MajikTSARequestV3,
    MajikTimestampPolicyV3, MajikTimestampV3, MultiSigEnvelopeV3JSON, PolicyEvaluationV3, PolicyIntegrityV3,
    SealOptionsV3, SealVerificationV3, SignOptionsV3, SignTSAOptionsV3, SignatureEntryV3, SignerKeyEntryV3,
    SignerKeySourceV3, TSADigestScopeV3, TSADigestV3, TSASignerIdentityV3, TSAVerificationOptionsV3,
    TSAVerificationResultV3, VerificationResultV3, VerifyEnvelopeOptionsV3, VerifyOptionsV3,
};
pub use crate::protocol::v3::MajikSignatureRecordV3;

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
pub use crate::core::payload_v3::{
    build_signing_payload_v3, PayloadFieldsV3, PayloadKeyEntryV3, MAJIK_SIGNATURE_V3_DOMAIN,
};
pub use crate::core::session_context::{
    build_session_context_hash, build_session_context_hash_v2, MajikSessionSigningContext,
    MAJIK_SESSION_CONTEXT_V2_DOMAIN,
};
pub use crate::core::signature::{
    build_rfc10073_message_representative, MajikKeySignatureAdapter, MajikSignatureHandler,
    SignatureAlgorithmInfo, SignatureHandlerRegistry, SignatureValidator, DEFAULT_SIGNATURE_ALGORITHMS,
    SIGNATURE_PROFILE_HYBRID_LIGHT_ALGORITHMS, SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS,
    SIGNATURE_PROFILE_MAXIMUM_PQ_ALGORITHMS, SIGNATURE_PROFILE_PQ_HYBRID_COMPACT_ALGORITHMS,
};
pub use crate::core::validator::CoreSignatureValidator;
pub use crate::protocol::v1::validator::MajikSignatureValidator;
pub use crate::protocol::v1::validator::MajikSignatureValidator as MajikSignatureValidatorV1;
pub use crate::protocol::v2::validator::MajikSignatureValidator as MajikSignatureValidatorV2;
pub use crate::protocol::v2::{
    find_signature_revision_index, verify_signature_order_v2, AllowlistCheckResultV2, BatchFileInputV2,
    BatchSignFailureV2, BatchSignModeV2, BatchSignOptionsV2, BatchSignResultV2, BatchStreamingOptionsV2,
    BatchStreamingProgressV2, BatchStreamingVerifyOptionsV2, BatchVerifyInputV2, BatchVerifyOptionsV2,
    BatchVerifySummaryV2, CanSignResultV2, ChainAnchorV2, EnvelopeAlgorithmRuleV2, EnvelopeInfoV2,
    EnvelopeInputV2, EnvelopePolicyDataV2, EnvelopePolicyOptionsV2, EnvelopePolicyV2, EnvelopeSignerRuleV2,
    ExpectedSignerV2, FileChainVerificationV2, FileSignatureVerificationV2, FileVerificationV2,
    FileVerifyResultV2, FileVerifyStatusV2, MajikSignatureBatchV2, MajikSignatureCompactV2JSON,
    MajikSignatureEmbedV2, MajikSignatureEnvelopeV2, MajikSignatureMapV2, MajikSignatureRecordV2,
    MajikSignatureSessionV2, MajikSignatureV2, MajikSignatureV2JSON, MjksMapEntryV2, MjksMapV2EnvelopeEntry,
    MjksMapV2FindResult, MjksMapV2HashPayload, MjksMapV2Input, MjksMapV2JSON, MjksMapV2ResolveResult,
    MjksMapV2ResolveStatus, OrderViolationV2, PolicyIntegrityV2, RevisionCheckResultV2,
    RevisionCheckStatusV2, RevisionCommitmentResultV2, RevisionSetVerificationV2, SealInfoV2,
    SeparateSignatureV2, SessionFileSignResultV2, SessionVerificationResultV2, SignFileDetachedV2Result,
    SignFileV2Options, SignFileV2Result, SignOptionsV2, SignatoriesFilterV2, SignatoriesResultV2,
    SignatoryInfoV2, SignatureEntry, SignatureOrderResultV2, SignerKeyEntry, SignerOrderStatusV2,
    SoftTieWarningV2, StreamingBatchFileInputV2, StreamingBatchVerifyInputV2, TimestampSourceV2,
    V2HashAlgorithm, VerificationKeySourceV2, VerificationResultV2, VerifyFileOrderV2Options,
    VerifyFileRevisionsV2Options, VerifyFileV2Options, VerifySignatureOrderV2Options,
};

// ── Streaming content hashing (compatibility namespace) ─────────────────────
pub use crate::core::hash::streaming::*;

pub use crate::facade::MajikSignature;
