//! Port of `core/types.ts`. TS interfaces become serde structs (camelCase on the wire, so
//! JSON is interchangeable with the TypeScript library); `undefined` → `Option` that is
//! skipped when `None`.

use serde::{Deserialize, Serialize};

use crate::anchor::types::MajikChainAnchor;
pub use crate::core::constants::ContentType;
use crate::core::session_context::MajikSessionSigningContext;

/// ISO 8601 timestamp string (same alias as majik-key).
pub type ISODateString = String;
/// Base64-encoded SHA-256 of a MajikKey's X25519 public key (same alias as majik-key).
pub type MajikKeyFingerprint = String;

/// Base64-encoded Ed25519 signature.
pub type ED25519Signature = String;
/// Base64-encoded ML-DSA-87 signature.
pub type MLDSA87Signature = String;

/// Alias kept for parity with the TS name.
pub type MajikSignatureEnvelopeJSON = MultiSigEnvelope;

// ─── Per-signer envelope ─────────────────────────────────────────────────────

/// The serialized, self-describing form of one signer's signature (TS `MajikSignatureJSON`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// JSON-compatible representation of one signer’s hybrid signature record.
///
/// Binary values use canonical Base64 strings in this logical model; CBOR wire
/// adapters convert those values to native byte strings for container v2.
pub struct MajikSignatureJSON {
    /// Always `1`.
    pub version: u8,
    /// Majik Key fingerprint identifying the signer.
    pub signer_id: MajikKeyFingerprint,
    /// Base64-encoded Ed25519 public key for the signer.
    pub signer_ed_public_key: String,
    /// Base64-encoded ML-DSA-87 public key for the signer.
    pub signer_ml_dsa_public_key: String,
    /// Base64-encoded SHA-256 digest of the original content bytes.
    pub content_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional content-type metadata bound into the signature payload.
    pub content_type: Option<String>,
    /// Canonical timestamp associated with the signature.
    pub timestamp: ISODateString,
    /// Base64-encoded Ed25519 signature over the canonical V1 payload.
    pub ed_signature: ED25519Signature,
    /// Base64-encoded ML-DSA-87 signature over the canonical V1 payload.
    pub ml_dsa_signature: MLDSA87Signature,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional Base64-encoded SHA-256 commitment to the signer allowlist.
    pub allowlist_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional expiry timestamp covered by the signature.
    pub valid_until: Option<ISODateString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional SHA-256 commitment to the file-revision chain.
    pub version_chain_hash: Option<String>,
    /// Base64 SHA-256 commitment to the SignRoom session, challenge, and policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_context_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional timestamp-authority token attached to this signature.
    pub tsa: Option<MajikTimestamp>,
}

/// Wire/storage-optimized form: public keys stripped (TS `MajikSignatureCompactJSON`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Compact/abbreviated JSON representation used by the compatibility API.
pub struct MajikSignatureCompactJSON {
    /// Always `1`.
    pub v: u8,
    /// Majik Key fingerprint identifying the signer.
    pub signer_id: MajikKeyFingerprint,
    /// Base64-encoded SHA-256 digest of the signed content.
    pub content_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional signed content-type metadata.
    pub content_type: Option<String>,
    /// Canonical timestamp associated with the signature.
    pub timestamp: ISODateString,
    /// Base64-encoded Ed25519 signature; public keys are omitted from the compact form.
    pub ed_signature: ED25519Signature,
    /// Base64-encoded ML-DSA-87 signature; public keys are omitted from the compact form.
    pub ml_dsa_signature: MLDSA87Signature,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional commitment to the signer allowlist.
    pub allowlist_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional expiry timestamp retained from the full record.
    pub valid_until: Option<ISODateString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional commitment to the file-revision chain.
    pub version_chain_hash: Option<String>,
    /// Optional signed SignRoom session-context commitment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_context_hash: Option<String>,
}

// ─── Trusted timestamps ──────────────────────────────────────────────────────

/// Scope of a Trusted Timestamp Authority digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TsaDigestScope {
    Content,
    Signature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// Algorithm and digest value requested from or returned by a timestamp authority.
pub struct TsaDigest {
    /// Always `"SHA-256"`.
    pub algorithm: String,
    /// Base64-encoded digest value attested to by the timestamp authority.
    pub value: String,
    /// Omitted for legacy content-hash timestamps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<TsaDigestScope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Claimed timestamp-authority identity embedded in a signed TSA payload.
pub struct MajikTsaIdentity {
    /// Stable identifier for the timestamp authority.
    pub id: String,
    /// Majik Key fingerprint of the timestamp authority's signing key.
    pub signer_fingerprint: String,
}

/// The payload a TSA signs (TS `MajikTSAPayload`). Field order is part of the canonical bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MajikTsaPayload {
    /// Digest and scope covered by the timestamp token.
    pub digest: TsaDigest,
    /// Request nonce bound into the signed TSA payload.
    pub nonce: String,
    /// Timestamp asserted by the authority.
    pub timestamp: String,
    /// Identity of the timestamp authority issuing the token.
    pub tsa: MajikTsaIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// Digest descriptor sent by an application to its timestamp service.
pub struct MajikTsaRequest {
    /// Digest request to be signed by the timestamp authority.
    pub digest: TsaDigest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// Timestamp token containing the TSA payload and its own hybrid Majik Signature record.
pub struct MajikTimestamp {
    /// Always `1`.
    pub version: u8,
    /// Timestamp-token identifier.
    pub id: String,
    /// Timestamp-authority payload covered by the token signature.
    pub payload: MajikTsaPayload,
    /// Hybrid V1 signature authenticating the TSA payload.
    pub signature: Box<MajikSignatureJSON>,
}

// ─── Multi-sig envelope ──────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Public-key identity permitted by an envelope allowlist.
pub struct ExpectedSigner {
    /// Majik Key fingerprint identifying the expected signer.
    pub signer_id: MajikKeyFingerprint,
    /// Base64-encoded trusted Ed25519 public key.
    pub ed_public_key: String,
    /// Base64-encoded trusted ML-DSA-87 public key.
    pub ml_dsa_public_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Logical multi-signer envelope containing signatures and optional allowlist, seal, anchors, and revision metadata.
pub struct MultiSigEnvelope {
    /// Always `1`.
    pub version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional list of signer identities authorized to append signatures.
    pub allowlist: Option<Vec<ExpectedSigner>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Fingerprint of the signer that established the allowlist.
    pub allowlist_signer_id: Option<MajikKeyFingerprint>,
    /// Per-signer V1 signature records contained in this envelope.
    pub signatures: Vec<MajikSignatureJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional digest committing to the sealed envelope state.
    pub seal_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional timestamp at which the envelope was sealed.
    pub seal_timestamp: Option<ISODateString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional fingerprint or identifier of the sealing signer.
    pub sealed_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional external chain-anchor metadata associated with the envelope.
    pub chain_anchors: Option<Vec<MajikChainAnchor>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional revision history for documents changed between signing steps.
    pub file_versions: Option<Vec<FileVersion>>,
}

/// A signer's raw public keys (TS `MajikSignerPublicKeys`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikSignerPublicKeys {
    /// Majik Key fingerprint associated with this public-key set.
    pub signer_id: MajikKeyFingerprint,
    /// 32 bytes.
    pub ed_public_key: Vec<u8>,
    /// 2592 bytes.
    pub ml_dsa_public_key: Vec<u8>,
}

// ─── Options & results ───────────────────────────────────────────────────────

/// Options for signing (TS `SignOptions & { allowlistHash?, versionChainHash? }`).
///
/// `allowlist_hash` and `version_chain_hash` are injected internally by the embed layer.
#[derive(Debug, Clone, Default)]
pub struct SignOptions {
    /// Optional content-type metadata included in the signed payload.
    pub content_type: Option<String>,
    /// Optional timestamp override; omitted values use the implementation default.
    pub timestamp: Option<ISODateString>,
    /// Optional allowlist to commit to when establishing a restricted envelope.
    pub expected_signers: Option<Vec<ExpectedSigner>>,
    /// Optional expiry timestamp covered by the signature.
    pub valid_until: Option<String>,
    /// Optional precomputed allowlist commitment.
    pub allowlist_hash: Option<String>,
    /// Optional precomputed file-revision-chain commitment.
    pub version_chain_hash: Option<String>,
    /// Optional SHA-256 commitment to a canonical SignRoom session context.
    pub session_context_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Result of checking one signature against content and an expected public-key identity.
pub struct VerificationResult {
    /// Whether the hybrid signature verification succeeded.
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Fingerprint of the signer record, when available.
    pub signer_id: Option<MajikKeyFingerprint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Content digest carried by the signature, when available.
    pub content_hash: Option<String>,
    /// Timestamp associated with the signature record.
    pub timestamp: ISODateString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional content-type metadata from the record.
    pub content_type: Option<String>,
    /// Signed SignRoom session-context commitment, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_context_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Name of the file-format handler used during verification, when applicable.
    pub handler: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Human-readable explanation when verification is unsuccessful.
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Whether verification failed because the record has expired.
    pub expired: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Structural result of recomputing and comparing an envelope seal commitment.
pub struct SealVerificationResult {
    /// Whether the envelope's structural seal hash matches.
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Fingerprint of the signer recorded as the sealer, when available.
    pub sealed_by: Option<MajikKeyFingerprint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Timestamp recorded when the envelope was sealed.
    pub seal_timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Explanation when the seal is absent or invalid.
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Read-only description of the seal currently attached to an envelope.
pub struct SealInfo {
    /// Digest that commits to the sealed envelope state.
    pub seal_hash: String,
    /// Timestamp recorded when the envelope was sealed.
    pub seal_timestamp: ISODateString,
    /// Fingerprint of the signer that sealed the envelope.
    pub sealed_by: MajikKeyFingerprint,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Display-oriented information about one signer in an envelope; it is not a verification result.
pub struct SignatoryInfo {
    /// Majik Key fingerprint identifying this signatory.
    pub signer_id: MajikKeyFingerprint,
    /// Base64-encoded Ed25519 public key associated with the signatory.
    pub ed_public_key: String,
    /// Base64-encoded ML-DSA-87 public key associated with the signatory.
    pub ml_dsa_public_key: String,
    /// Whether this signatory has a signature record in the envelope.
    pub has_signed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Timestamp of the signatory's signature, when present.
    pub signed_at: Option<ISODateString>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
/// Grouped signatory information for signed, pending, or filtered participants.
pub struct SignatoriesResult {
    /// All signatories known to the envelope.
    pub all: Vec<SignatoryInfo>,
    /// Signatories that have already signed.
    pub signed: Vec<SignatoryInfo>,
    /// Allowlisted signatories that have not yet signed.
    pub pending: Vec<SignatoryInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
/// Selects which categories of signers are returned by envelope status queries.
pub enum SignatoriesFilter {
    All,
    Signed,
    Pending,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Summary of envelope state, including signer counts, allowlist, seal, and revision metadata.
pub struct EnvelopeInfo {
    /// Whether the envelope contains multiple signer records.
    pub is_multi_sig: bool,
    /// Whether more than one distinct signatory is represented.
    pub has_multiple_signatories: bool,
    /// Whether seal metadata is present on the envelope.
    pub is_sealed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Seal metadata, when the envelope is sealed.
    pub seal_info: Option<SealInfo>,
    /// Information about the signer that established the allowlist, when present.
    pub issuer: Option<SignatoryInfo>,
    /// Signed and pending signatory details, when available.
    pub signatories: Option<SignatoriesResult>,
    /// Allowlisted signer identities, when present.
    pub allowlist: Option<Vec<ExpectedSigner>>,
    /// Number of per-signer signature records in the envelope.
    pub signature_count: usize,
}

// ─── Embed options / handler interface ───────────────────────────────────────

#[derive(Debug, Clone, Default)]
/// Format-handler options controlling embedded envelope encoding and fallback behavior.
pub struct EmbedOptions {
    /// Optional MIME type hint used to choose a file-format handler.
    pub mime_type: Option<String>,
    /// Force the generic trailing-block embedding handler.
    pub force_fallback: bool,
}

#[derive(Debug, Clone, Default)]
/// Format selection hints for extracting an embedded envelope from file bytes.
pub struct ExtractOptions {
    /// Optional MIME type hint used when extracting an embedded envelope.
    pub mime_type: Option<String>,
}

#[derive(Debug, Clone, Default)]
/// Options used when checking an envelope embedded in a file.
pub struct VerifyEmbeddedOptions {
    /// Optional MIME type hint used when selecting the file handler.
    pub mime_type: Option<String>,
    /// Optional expected signer fingerprint used to select the V1 verification key.
    pub expected_signer_id: Option<String>,
}

// ─── Batch / MJKSMAP ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// One logical file entry in a MJKSMAP manifest.
///
/// `content_hash` is a canonical Base64 SHA-256 digest in the JSON model and
/// a 32-byte CBOR byte string in MJKSMAP v2.
pub struct MjksMapEntry {
    /// Normalized relative path of the file represented by this entry.
    pub path: String,
    /// Base64-encoded SHA-256 digest of the original file bytes.
    pub content_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional size of the original file, in bytes.
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional MIME type associated with the file.
    pub mime_type: Option<String>,
    /// Signature envelope associated with this file.
    pub envelope: MajikSignatureEnvelopeJSON,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Schema-v1 logical JSON model for a MJKSMAP batch manifest.
/// The binary container version is separate: writers emit v2 CBOR and readers also accept v1 JSON.
pub struct MjksMapJSON {
    /// Always `1`.
    pub version: u8,
    /// Timestamp at which the manifest was generated.
    pub created_at: ISODateString,
    /// File entries indexed by normalized relative path.
    pub entries: Vec<MjksMapEntry>,
}

#[derive(Debug, Clone, PartialEq, Default)]
/// Path lookup result, including whether an optional supplied file hash matched.
pub struct MjksMapFindResult {
    /// Whether a matching manifest entry was found.
    pub found: bool,
    /// Matching entry, when found.
    pub entry: Option<MjksMapEntry>,
    /// Whether the supplied content digest matched the entry digest, when comparison was requested.
    pub hash_matches: Option<bool>,
}

#[derive(Debug, Clone, Default)]
/// In-memory file input used by non-streaming batch detached signing.
pub struct BatchFileInput {
    /// Relative path identifying the file in the batch.
    pub path: String,
    /// File bytes (TS `Blob`).
    pub blob: Vec<u8>,
    /// Declared MIME type (TS `Blob.type`); empty/`None` = unknown.
    pub mime_type: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
/// Selects a single MJKSMAP result or one detached MJKSIG per input file.
pub enum BatchSignMode {
    #[default]
    Map,
    Separate,
}

#[derive(Debug, Clone, Default)]
/// Options shared by in-memory and streaming batch signing.
pub struct BatchSignOptions {
    /// Optional content-type metadata applied to batch signatures.
    pub content_type: Option<String>,
    /// Optional timestamp override applied to batch signatures.
    pub timestamp: Option<ISODateString>,
    /// Optional signer allowlist applied to each newly created envelope.
    pub expected_signers: Option<Vec<ExpectedSigner>>,
    /// Optional expiry timestamp applied to new batch signatures.
    pub valid_until: Option<ISODateString>,
    /// Batch signing mode controlling how entries are produced.
    pub mode: Option<BatchSignMode>,
    /// Whether processing continues after an individual file fails.
    pub continue_on_error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Per-file batch-signing failure returned when continue-on-error is enabled.
pub struct BatchSignFailure {
    /// Relative path of the file that failed to sign.
    pub path: String,
    /// Diagnostic message describing the signing failure.
    pub error: String,
}

#[derive(Debug, Clone, Default)]
/// In-memory file input for resolving and verifying a MJKSMAP entry.
pub struct BatchVerifyInput {
    /// Relative path identifying the file to verify.
    pub path: String,
    /// File bytes supplied for verification.
    pub blob: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
/// Per-file resolution and verification outcome for MJKSMAP batch verification.
pub enum FileVerifyStatus {
    Verified,
    Invalid,
    Tampered,
    NotInMap,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Detailed result for one file processed against a MJKSMAP manifest.
pub struct FileVerifyResult {
    /// Path or manifest entry associated with this verification result.
    pub path: String,
    /// Outcome category assigned to this file during manifest verification.
    pub status: FileVerifyStatus,
    /// Per-signer cryptographic verification results for the file.
    pub results: Option<Vec<VerificationResult>>,
    /// Human-readable explanation when the file could not be verified.
    pub reason: Option<String>,
    /// Original manifest path when the file was located by content hash after relocation.
    pub relocated_from: Option<String>,
}

#[derive(Debug, Clone, Default)]
/// Controls missing-file handling and MIME hints during batch verification.
pub struct BatchVerifyOptions {
    /// Optional signer fingerprint used to select the expected V1 signer.
    pub expected_signer_id: Option<MajikKeyFingerprint>,
    /// Optional verification-time override for expiry checks.
    pub now: Option<jiff::Timestamp>,
    /// Whether every manifest entry must be present for the batch to be considered complete.
    pub require_all_present: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
/// Aggregate counts and overall validity derived from per-file verification results.
pub struct BatchVerifySummary {
    /// Total number of manifest entries considered.
    pub total: usize,
    /// Number of files that passed verification.
    pub verified: usize,
    /// Number of files with invalid signatures or integrity metadata.
    pub invalid: usize,
    /// Number of files whose bytes did not match the recorded content hash.
    pub tampered: usize,
    /// Number of supplied files that are not represented in the manifest.
    pub not_in_map: usize,
    /// Whether the batch satisfies the configured aggregate verification requirements.
    pub all_valid: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
/// Describes whether a MJKSMAP file matched its path, was relocated by hash, was tampered, or was absent.
pub enum MjksMapResolveStatus {
    PathMatch,
    PathTampered,
    Relocated,
    NotFound,
}

#[derive(Debug, Clone, PartialEq)]
/// Entry resolution result, including the original path when a matching file was relocated.
pub struct MjksMapResolveResult {
    /// Resolution outcome, including whether a file matched by path or content hash.
    pub status: MjksMapResolveStatus,
    /// Resolved manifest entry, when a match is found.
    pub entry: Option<MjksMapEntry>,
    /// Original manifest path associated with a content-hash match.
    pub original_path: Option<String>,
}

// ─── Revisions ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Metadata-only entry in an append-only document revision chain.
pub struct FileVersion {
    /// One-based revision sequence number.
    pub version: u32,
    /// Canonical timestamp at which the revision was created.
    pub timestamp: ISODateString,
    /// Base64-encoded SHA-256 digest of the revision's document bytes.
    pub content_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Digest of the preceding revision entry; absent for the first revision.
    pub previous_version_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional signer fingerprint associated with this revision.
    pub created_by: Option<MajikKeyFingerprint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional human-readable description of the revision.
    pub message: Option<String>,
}

/// `VerificationResult` + `commitmentOnly: true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevisionCommitmentResult {
    #[serde(flatten)]
    /// Base digest before applying the revision-chain commitment.
    pub base: VerificationResult,
    /// Digest representing the revision-chain commitment without re-reading the full document.
    pub commitment_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Structural and cryptographic verification summary for an embedded or detached revision chain.
pub struct FileChainVerification {
    /// Latest revision entry in the validated chain, when present.
    pub latest: VerificationResult,
    /// Ordered revision history included in the envelope.
    pub history: Vec<RevisionCommitmentResult>,
    /// Whether the complete revision chain passed validation.
    pub chain_valid: bool,
}

#[derive(Debug, Clone)]
/// Server-provided inputs used to sign a file for one SignRoom session attempt.
pub struct SessionFileSignOptions {
    /// Session, challenge, and immutable policy data bound into the signature.
    pub session_context: MajikSessionSigningContext,
    /// Optional content-type metadata to bind into the signature.
    pub content_type: Option<String>,
    /// Optional signing timestamp override.
    pub timestamp: Option<ISODateString>,
    /// Optional MIME type hint used to select the file handler.
    pub mime_type: Option<String>,
    /// Optional signer allowlist to establish for the session envelope.
    pub expected_signers: Option<Vec<ExpectedSigner>>,
    /// Optional expiry timestamp for the participant's signature.
    pub valid_until: Option<ISODateString>,
    /// Existing envelope to extend when another participant signs.
    pub existing_envelope: Option<crate::protocol::v1::envelope::EnvelopeInput>,
    /// Optional timestamp-authority token attached to the participant signature.
    pub tsa: Option<MajikTimestamp>,
    /// Exact FileVersion entry to append and commit in this signature.
    pub file_version: Option<FileVersion>,
    /// Exact prior document bytes before this participant's visual stamp.
    /// Mutually exclusive with file_version.
    pub prior_file: Option<Vec<u8>>,
    /// Optional human-readable message associated with the participant's revision.
    pub message: Option<String>,
}

impl SessionFileSignOptions {
    /// Create session signing options with every optional setting unset.
    pub fn new(session_context: MajikSessionSigningContext) -> Self {
        Self {
            session_context,
            content_type: None,
            timestamp: None,
            mime_type: None,
            expected_signers: None,
            valid_until: None,
            existing_envelope: None,
            tsa: None,
            file_version: None,
            prior_file: None,
            message: None,
        }
    }
}

/// Result of session-aware detached signing, including binary MJKSIG sidecar bytes.
#[derive(Debug, Clone)]
pub struct SessionFileSignResult {
    /// Clean document bytes returned by the detached session-signing workflow.
    pub blob: Vec<u8>,
    /// Updated logical envelope containing the participant signature.
    pub envelope: crate::protocol::v1::envelope::MajikSignatureEnvelope,
    /// New signer record created for this participant.
    pub signature: crate::protocol::v1::signature::MajikSignature,
    /// Name of the format handler used to prepare the document.
    pub handler: String,
    /// MIME type resolved for the document.
    pub mime_type: String,
    /// Serialized detached `.mjksig` container.
    pub mjksig: Vec<u8>,
}

/// Strict verification options for a detached SignRoom document.
#[derive(Debug, Clone, Default)]
pub struct SessionFileVerifyOptions {
    /// Authoritative session/challenge/policy context, keyed by signer fingerprint.
    pub expected_session_contexts: std::collections::HashMap<String, MajikSessionSigningContext>,
    /// Trusted Ed25519 + ML-DSA-87 keys, keyed by signer fingerprint.
    pub expected_signer_public_keys: std::collections::HashMap<String, MajikSignerPublicKeys>,
    /// Optional MIME type hint used to select a file-format handler.
    pub mime_type: Option<String>,
    /// Optional verification-time override for deterministic expiry checks.
    pub now: Option<jiff::Timestamp>,
    /// Optional independently trusted TSA key. Without it, TSA self-consistency is checked only.
    pub trusted_tsa_public_keys: Option<MajikSignerPublicKeys>,
    /// Whether session verification requires each applicable signature to carry a TSA token.
    pub require_tsa: bool,
    /// Whether each TSA token must verify against independently trusted TSA keys.
    pub require_trusted_tsa: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Verification result for one timestamp token associated with a session signature.
pub struct SessionFileTsaVerificationResult {
    /// Fingerprint of the participant whose timestamp is being reported.
    pub signer_id: MajikKeyFingerprint,
    /// Whether a timestamp token was attached to the participant's signature.
    pub present: bool,
    /// Whether the timestamp token's payload and signature are valid.
    pub valid: bool,
    /// True only when verification was pinned to trusted_tsa_public_keys.
    pub trusted: bool,
    /// Explanation when the timestamp token is missing or invalid.
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Combined result for SignRoom participant, revision-chain, and TSA verification.
pub struct SessionFileVerificationResult {
    /// Whether the session-bound file workflow passed all required checks.
    pub valid: bool,
    /// Verification result for each participant signature.
    pub results: Vec<VerificationResult>,
    /// Integrity result for the participant/revision chain.
    pub chain: Option<FileChainVerification>,
    /// Timestamp verification state for each participant.
    pub tsa_results: Vec<SessionFileTsaVerificationResult>,
    /// Explanation for an unsuccessful session verification.
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
/// Outcome when matching a supplied historical revision to a recorded file-version entry.
pub enum RevisionCheckStatus {
    Verified,
    Unmatched,
    ChainBroken,
    SignatureInvalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Per-version outcome returned when checking an archived revision set.
pub struct RevisionCheckResult {
    /// Revision number being checked.
    pub version: u32,
    /// Outcome of the revision-specific integrity check.
    pub status: RevisionCheckStatus,
    /// Fingerprint of the signer associated with this revision, when available.
    pub signer_id: Option<MajikKeyFingerprint>,
    /// Explanation for a failed or incomplete revision check.
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Complete verification result for the supplied historical revisions and final document.
pub struct RevisionSetVerification {
    /// Whether every revision in the supplied set passed validation.
    pub all_valid: bool,
    /// Whether the supplied revisions form a complete expected set.
    pub is_complete_set: bool,
    /// Per-revision verification outcomes.
    pub results: Vec<RevisionCheckResult>,
}

// ─── Results that embed other module types ───────────────────────────────────

use crate::protocol::v1::envelope::MajikSignatureEnvelope;
use crate::protocol::v1::mjksmap::MajikSignatureMap;

#[derive(Debug, Clone)]
/// Extracted envelope and metadata describing the format handler that found it.
pub struct ExtractResult {
    /// Parsed envelope extracted from the file, when one is present.
    pub envelope: MajikSignatureEnvelope,
    /// Name of the handler that extracted the envelope.
    pub handler: String,
}

/// TS `BatchSignResult` — a discriminated union on `mode`.
#[derive(Debug, Clone)]
pub enum BatchSignResult {
    Map {
        map: MajikSignatureMap,
        /// The `.mjksmap` bytes (TS `mapBlob`).
        map_blob: Vec<u8>,
        failures: Vec<BatchSignFailure>,
    },
    Separate {
        /// `(path, .mjksig bytes)` per file.
        signatures: Vec<SeparateSignature>,
        failures: Vec<BatchSignFailure>,
    },
}

#[derive(Debug, Clone)]
/// Detached MJKSIG sidecar bytes paired with their source file path.
pub struct SeparateSignature {
    /// Path associated with the detached signature artifact.
    pub path: String,
    /// Serialized detached signature bytes.
    pub blob: Vec<u8>,
}

/// TS `FileLike` is `Blob | File | Uint8Array | ArrayBuffer`; in Rust it is just bytes.
pub type FileLike<'a> = &'a [u8];
