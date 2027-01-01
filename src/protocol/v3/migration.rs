//! Explicit V1/V2 byte-preservation evidence for V3 migration workflows.
//!
//! This module never upgrades or re-signs legacy artifacts. It wraps the exact
//! source bytes and their SHA-256 digest so callers can retain the original
//! representation and continue verifying it with the corresponding V1/V2
//! verifier.

use crate::core::constants::MAX_ENVELOPE_BYTES;
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{base64_to_bytes, bytes_to_base64, HashAlgorithmId, MajikHash, MajikHashJSON};
use serde::{Deserialize, Serialize};

type R<T> = MajikSignatureResult<T>;

/// Domain label for applications that bind V3 metadata to retained legacy evidence.
pub const MAJIK_LEGACY_PRESERVATION_V3_DOMAIN: &str = "majikah-legacy-preservation-v3:";

/// Legacy logical protocol version preserved without conversion or re-signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LegacySourceVersionV3 {
    /// Original logical protocol V1.
    V1,
    /// Original logical protocol V2.
    V2,
}

impl LegacySourceVersionV3 {
    /// Return the source logical protocol number.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
        }
    }
}

/// Original serialized representation retained by the migration evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LegacyArtifactEncodingV3 {
    /// Original JSON text bytes.
    Json,
    /// Original CBOR bytes.
    Cbor,
    /// Complete original MJKSIG transport-container bytes.
    Mjksig,
}

/// Options for preserving an exact V1 or V2 artifact representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreserveLegacyArtifactOptionsV3 {
    /// Declared logical source protocol version.
    pub source_version: LegacySourceVersionV3,
    /// Original serialized representation.
    pub source_encoding: LegacyArtifactEncodingV3,
    /// Optional canonical import timestamp; system UTC time is used when omitted.
    pub imported_at: Option<String>,
}

/// Evidence record containing the exact original legacy bytes and their integrity hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LegacyArtifactEvidenceV3 {
    /// Original logical protocol version.
    pub source_version: LegacySourceVersionV3,
    /// Original serialized representation.
    pub source_encoding: LegacyArtifactEncodingV3,
    /// Exact source artifact bytes, encoded as canonical standard Base64.
    pub source_bytes: String,
    /// SHA-256 integrity digest of the exact retained source bytes.
    pub source_hash: MajikHashJSON,
    /// Canonical UTC time when the evidence wrapper was created.
    pub imported_at: String,
    /// True because the source must still be checked using its original verifier.
    pub requires_legacy_verification: bool,
    /// False because preservation does not reissue or translate signatures.
    pub legacy_signatures_reissued: bool,
}

/// Result of checking preserved-byte integrity only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyMigrationVerificationV3 {
    /// Whether source bytes match the recorded SHA-256 digest.
    pub valid: bool,
    /// Logical protocol version that must be used for legacy verification.
    pub source_version: LegacySourceVersionV3,
    /// Retained SHA-256 source digest.
    pub source_hash: MajikHashJSON,
    /// Explanation when byte integrity fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn validate_imported_at(value: &str) -> R<()> {
    let timestamp = value.parse::<jiff::Timestamp>().map_err(|error| {
        MajikSignatureError::validation_with_cause(
            "importedAt must be a canonical ISO-8601 UTC timestamp",
            Some("importedAt"),
            MajikSignatureError::with_cause("Timestamp parsing failed", error),
        )
    })?;
    if crate::core::time::to_iso_string(timestamp) != value {
        return Err(MajikSignatureError::validation(
            "importedAt must be a canonical ISO-8601 UTC timestamp",
            Some("importedAt"),
        ));
    }
    Ok(())
}

/// Preserve exact legacy bytes without changing the source protocol or signatures.
///
/// This computes a SHA-256 integrity hash over the provided bytes. It does not
/// parse, translate, verify or re-sign the contained artifact.
pub fn preserve_legacy_artifact_for_v3(
    source_bytes: &[u8],
    options: &PreserveLegacyArtifactOptionsV3,
) -> R<LegacyArtifactEvidenceV3> {
    if source_bytes.is_empty() || source_bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(MajikSignatureError::validation(
            "Legacy artifact must be non-empty bytes within the envelope size limit",
            Some("sourceBytes"),
        ));
    }
    let imported_at = options.imported_at.clone().unwrap_or_else(crate::core::time::now_iso);
    validate_imported_at(&imported_at)?;
    let source_hash = MajikHash::digest(source_bytes, HashAlgorithmId::Sha256).to_json();
    Ok(LegacyArtifactEvidenceV3 {
        source_version: options.source_version,
        source_encoding: options.source_encoding,
        source_bytes: bytes_to_base64(source_bytes),
        source_hash,
        imported_at,
        requires_legacy_verification: true,
        legacy_signatures_reissued: false,
    })
}

/// Verify evidence metadata and compare the retained bytes with their SHA-256 hash.
///
/// A successful result proves only byte-preservation integrity. It is not a
/// V1/V2 signature verification; callers must still invoke the historical
/// verifier selected by sourceVersion.
pub fn verify_legacy_artifact_evidence_v3(
    evidence: &LegacyArtifactEvidenceV3,
) -> R<LegacyMigrationVerificationV3> {
    if !evidence.requires_legacy_verification || evidence.legacy_signatures_reissued {
        return Err(MajikSignatureError::validation(
            "Legacy evidence must require legacy verification and must not claim signatures were reissued",
            Some("legacySignaturesReissued"),
        ));
    }
    validate_imported_at(&evidence.imported_at)?;
    let maximum_base64_length = MAX_ENVELOPE_BYTES.div_ceil(3).saturating_mul(4);
    if evidence.source_bytes.is_empty() || evidence.source_bytes.len() > maximum_base64_length {
        return Err(MajikSignatureError::validation(
            "Legacy source bytes are empty or exceed the configured size limit",
            Some("sourceBytes"),
        ));
    }
    let bytes = base64_to_bytes(&evidence.source_bytes)?;
    if bytes.is_empty()
        || bytes.len() > MAX_ENVELOPE_BYTES
        || bytes_to_base64(&bytes) != evidence.source_bytes
    {
        return Err(MajikSignatureError::validation(
            "Legacy source bytes are not canonical Base64 or exceed the size limit",
            Some("sourceBytes"),
        ));
    }
    let expected = MajikHash::from_json(&evidence.source_hash)?;
    if expected.alg() != HashAlgorithmId::Sha256 {
        return Err(MajikSignatureError::validation(
            "Legacy source integrity hashes must use SHA-256",
            Some("sourceHash.alg"),
        ));
    }
    let actual = MajikHash::digest(&bytes, HashAlgorithmId::Sha256);
    let valid = actual.equals(&expected);
    Ok(LegacyMigrationVerificationV3 {
        valid,
        source_version: evidence.source_version,
        source_hash: expected.to_json(),
        reason: (!valid).then(|| "Legacy source bytes do not match the retained source hash".to_string()),
    })
}
