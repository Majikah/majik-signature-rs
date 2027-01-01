//! Version-3 signature and envelope wire contracts.
//!
//! V3 uses deterministic CBOR for cryptographic preimages. These models are
//! intentionally separate from V1 and V2: neither legacy model is normalized
//! into this protocol version.

use serde::{Deserialize, Serialize};

use crate::core::hash::{HashAlgorithmId, MajikHash, MajikHashJSON};

/// Public-key bytes associated with a V3 signature algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignerKeyEntryV3 {
    /// Registered namespaced signature algorithm identifier.
    pub id: String,
    /// Base64-encoded public-key bytes.
    pub public_key: String,
}

/// One algorithm-specific signature over a V3 deterministic-CBOR payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignatureEntryV3 {
    /// Registered signature algorithm identifier.
    pub alg: String,
    /// Base64-encoded signature bytes.
    pub signature: String,
}

/// Caller-sourced signer identity and complete public-key set.
///
/// Construct this descriptor from a trust source held by the verifier. A
/// descriptor copied from an untrusted envelope does not establish trust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpectedSignerV3 {
    /// Stable Majik Key fingerprint identifying the signer.
    pub signer_id: String,
    /// Complete trusted public-key set for the signer.
    pub keys: Vec<SignerKeyEntryV3>,
}

/// Which signer identities may contribute signatures to a V3 envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase", deny_unknown_fields)]
pub enum EnvelopeSignerRuleV3 {
    /// Any signer with an accepted algorithm profile may append.
    Open,
    /// Only the listed signer identities and complete key sets may append.
    Allowlist {
        /// Authorized signer identities.
        #[serde(rename = "allowedSigners")]
        allowed_signers: Vec<ExpectedSignerV3>,
    },
}

/// Which registered algorithm sets may be used by envelope signers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase", deny_unknown_fields)]
pub enum EnvelopeAlgorithmRuleV3 {
    /// Every signer must use the issuer's exact algorithm set.
    Issuer,
    /// Any registered algorithm set may be used.
    Open,
    /// Every signer may use a subset of this algorithm allowlist.
    Allowlist {
        /// Authorized algorithm identifiers.
        #[serde(rename = "allowedAlgorithms")]
        allowed_algorithms: Vec<String>,
    },
}

/// Minimum number of distinct caller-trusted signer identities required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvelopeQuorumV3 {
    /// Minimum number of distinct signer identities.
    pub minimum_signers: usize,
}

/// Issuer-authenticated V3 envelope policy.
///
/// The canonical policy digest is included in every V3 signature payload.
/// Quorum and required-signer rules are identity based; untrusted embedded keys
/// cannot satisfy the trusted requirements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvelopePolicyV3 {
    /// Policy schema version, fixed to 3.
    pub version: u8,
    /// Fingerprint of the signer that established the policy.
    pub issuer_signer_id: String,
    /// Sorted KeyIds chosen by the issuer and fixed for issuer-mode policy.
    pub issuer_algorithms: Vec<String>,
    /// Rule determining which signer identities may append records.
    pub signers: EnvelopeSignerRuleV3,
    /// Rule determining which registered signature algorithms may be used.
    pub algorithms: EnvelopeAlgorithmRuleV3,
    /// Signer identities that must appear in the envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_signers: Option<Vec<String>>,
    /// Minimum number of distinct caller-trusted signer identities required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quorum: Option<EnvelopeQuorumV3>,
}

/// Signer, algorithm, required-signer, and quorum rules supplied at creation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvelopePolicyOptionsV3 {
    /// Signer authorization rule to establish.
    pub signers: EnvelopeSignerRuleV3,
    /// Algorithm authorization rule to establish.
    pub algorithms: EnvelopeAlgorithmRuleV3,
    /// Identities that must be represented.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_signers: Option<Vec<String>>,
    /// Minimum number of trusted signer identities.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quorum: Option<EnvelopeQuorumV3>,
}

/// Complete JSON representation of one V3 signature record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikSignatureV3JSON {
    /// Logical signature-record schema version, fixed to 3.
    pub version: u8,
    /// Canonical signing-payload version, fixed to 3.
    pub payload_version: u8,
    /// Stable Majik Key fingerprint of the signer.
    pub signer_id: String,
    /// Public keys corresponding to the exact algorithm set.
    pub keys: Vec<SignerKeyEntryV3>,
    /// Algorithm-tagged digest of the original content bytes.
    pub content_hash: MajikHashJSON,
    /// Optional signed content-type metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Canonical timestamp associated with this signing operation.
    pub timestamp: String,
    /// Algorithm-specific signatures over the same canonical payload.
    pub signatures: Vec<SignatureEntryV3>,
    /// Mandatory digest binding this record to the issuer-authenticated policy.
    pub policy_hash: MajikHashJSON,
    /// Optional expiry instant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    /// Optional digest committing the signer to the file-revision chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_chain_hash: Option<MajikHashJSON>,
    /// Optional digest binding the signature to a SignRoom session context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_context_hash: Option<MajikHashJSON>,
    /// Signed hash of the immediately preceding immutable record in an envelope chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_signature_hash: Option<MajikHashJSON>,
    /// Optional request-bound V3 timestamp authority token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsa: Option<Box<MajikTimestampV3>>,
}

/// Compact V3 record without embedded public keys; callers rehydrate keys from trust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikSignatureCompactV3JSON {
    /// Compact-record version discriminator, fixed to 3.
    pub v: u8,
    /// Canonical signing-payload version, fixed to 3.
    pub payload_version: u8,
    /// Stable Majik Key fingerprint of the signer.
    pub signer_id: String,
    /// Algorithm-tagged digest of the signed content.
    pub content_hash: MajikHashJSON,
    /// Optional signed content-type metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Canonical signing timestamp.
    pub timestamp: String,
    /// Algorithm-specific signatures.
    pub signatures: Vec<SignatureEntryV3>,
    /// Mandatory issuer-authenticated policy commitment.
    pub policy_hash: MajikHashJSON,
    /// Optional expiry instant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    /// Optional file-revision-chain commitment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_chain_hash: Option<MajikHashJSON>,
    /// Optional SignRoom context commitment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_context_hash: Option<MajikHashJSON>,
    /// Signed hash of the immediately preceding immutable signature record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_signature_hash: Option<MajikHashJSON>,
}

/// Caller-controlled options for creating an authenticated V3 envelope seal.
#[derive(Clone, Default)]
pub struct SealOptionsV3 {
    /// Canonical UTC ISO-8601 timestamp; defaults to the current instant.
    pub timestamp: Option<String>,
    /// Digest algorithm for the envelope snapshot; defaults to SHA3-512.
    pub hash_algorithm: Option<HashAlgorithmId>,
    /// Optional caller-owned algorithm lifecycle policy used for the seal signature.
    pub algorithm_policy_provider:
        Option<std::sync::Arc<dyn crate::core::algorithm_policy::SignatureAlgorithmPolicyProvider>>,
}

impl std::fmt::Debug for SealOptionsV3 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SealOptionsV3")
            .field("timestamp", &self.timestamp)
            .field("hash_algorithm", &self.hash_algorithm)
            .field("algorithm_policy_provider", &self.algorithm_policy_provider.is_some())
            .finish()
    }
}

/// Issuer-bound authenticated snapshot seal for a V3 envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvelopeSealV3 {
    /// Seal schema version, fixed to 3.
    pub version: u8,
    /// Canonical timestamp at which the snapshot was sealed.
    pub timestamp: String,
    /// Fingerprint of the sealer.
    pub sealed_by: String,
    /// Algorithm-tagged hash of the canonical envelope snapshot.
    pub snapshot_hash: MajikHashJSON,
    /// V3 signature over the domain-separated seal payload.
    pub signature: Box<MajikSignatureV3JSON>,
}

/// Whether a TSA request attests to the original content or to the complete signature record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TSADigestScopeV3 {
    /// The digest covers only the original signed content bytes.
    Content,
    /// The digest covers the canonical V3 signature-record attestation.
    Signature,
}

/// Algorithm-tagged digest plus the scope that the timestamp authority attests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TSADigestV3 {
    /// Registered digest algorithm identifier.
    pub alg: String,
    /// Lowercase hexadecimal digest.
    pub hash: String,
    /// Whether this digest identifies content bytes or the signature attestation.
    pub scope: TSADigestScopeV3,
}

/// Versioned, nonce-bound request sent to a timestamp authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikTSARequestV3 {
    /// Request schema version, fixed to 3.
    pub version: u8,
    /// Caller-generated unique request identifier.
    pub request_id: String,
    /// Digest and scope to be timestamped.
    pub digest: TSADigestV3,
    /// Canonical Base64-encoded 32-byte request nonce.
    pub nonce: String,
    /// Timestamp asserted by the signature being timestamped.
    pub signed_at: String,
}

/// TSA identity fields included in the signed timestamp payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TSASignerIdentityV3 {
    /// Timestamp authority identifier.
    pub id: String,
    /// Canonical Base64-encoded 32-byte TSA signer fingerprint.
    pub signer_fingerprint: String,
    /// Optional timestamp authority policy identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
}

/// Canonical claims asserted and signed by a V3 timestamp authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikTSAPayloadV3 {
    /// Request identifier echoed from the request.
    pub request_id: String,
    /// Digest and scope echoed from the request.
    pub digest: TSADigestV3,
    /// Nonce echoed unchanged from the request.
    pub nonce: String,
    /// Canonical UTC timestamp asserted by the TSA signing operation.
    pub timestamp: String,
    /// Optional TSA-declared accuracy in milliseconds; not independent clock proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accuracy_ms: Option<u64>,
    /// TSA identity included in the signed payload.
    pub tsa: TSASignerIdentityV3,
}

/// Issuer policy committed by the V3 timestamp authority for its token signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikTimestampPolicyV3 {
    /// Timestamp policy schema version, fixed to 3.
    pub version: u8,
    /// Timestamp authority identifier.
    pub tsa_id: String,
    /// Canonical Base64-encoded 32-byte TSA signer fingerprint.
    pub signer_id: String,
    /// Sorted set of signature KeyIds used by the TSA.
    pub algorithms: Vec<String>,
}

/// Complete V3 timestamp token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikTimestampV3 {
    /// Timestamp token schema version, fixed to 3.
    pub version: u8,
    /// Timestamp payload schema version, fixed to 3.
    pub payload_version: u8,
    /// Caller- or TSA-generated token identifier.
    pub id: String,
    /// Canonical TSA assertions.
    pub payload: MajikTSAPayloadV3,
    /// TSA issuer policy committed by the nested signature.
    pub policy: MajikTimestampPolicyV3,
    /// Signature over the canonical, domain-separated TSA payload. Nested TSA tokens are prohibited.
    pub signature: Box<MajikSignatureV3JSON>,
}

/// TSA identity metadata used when issuing a timestamp token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsaIdentityV3 {
    /// Timestamp authority identifier.
    pub id: String,
    /// Expected TSA signer fingerprint; must match the Majik Key used to sign.
    pub signer_fingerprint: String,
    /// Optional caller-defined TSA policy identifier.
    pub policy_id: Option<String>,
}

/// Options controlling V3 timestamp issuance.
#[derive(Debug, Clone, Default)]
pub struct SignTSAOptionsV3 {
    /// Canonical UTC timestamp override; defaults to the current instant.
    pub timestamp: Option<String>,
    /// Token identifier override; defaults to a random UUID.
    pub id: Option<String>,
    /// TSA-declared accuracy in milliseconds (0 through 86,400,000).
    pub accuracy_ms: Option<u64>,
    /// Optional timestamp authority policy identifier.
    pub policy_id: Option<String>,
    /// Explicit signature algorithm set; defaults to the crate's V3 signature profile.
    pub algorithms: Option<Vec<String>>,
    /// Digest algorithm used for the timestamp-policy commitment.
    pub hash_algorithm: Option<HashAlgorithmId>,
    /// Optional caller-owned signing algorithm lifecycle policy.
    pub algorithm_policy_provider:
        Option<std::sync::Arc<dyn crate::core::algorithm_policy::SignatureAlgorithmPolicyProvider>>,
}

/// Caller-controlled requirements for checking a V3 timestamp token.
#[derive(Debug, Clone, Default)]
pub struct TSAVerificationOptionsV3 {
    /// Caller-trusted TSA signer descriptor.
    pub expected_tsa: Option<ExpectedSignerV3>,
    /// Optional caller-owned identity and key-lifecycle provider.
    pub trust_provider: Option<std::sync::Arc<dyn crate::core::trust::TrustProvider>>,
    /// Request expected to be echoed by the timestamp token.
    pub expected_request: Option<MajikTSARequestV3>,
    /// Current verification instant; defaults to the system clock.
    pub now: Option<jiff::Timestamp>,
    /// Reject tokens older than this many milliseconds; omitted means no maximum age.
    pub max_age_ms: Option<u64>,
    /// Maximum future skew in milliseconds; defaults to zero.
    pub max_future_skew_ms: Option<u64>,
    /// Optional caller-owned verification algorithm lifecycle policy.
    pub algorithm_policy_provider:
        Option<std::sync::Arc<dyn crate::core::algorithm_policy::SignatureAlgorithmPolicyProvider>>,
}

/// Separate cryptographic, trust, request-match and freshness results for a V3 timestamp token.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TSAVerificationResultV3 {
    /// Whether all required timestamp-token checks succeeded.
    pub valid: bool,
    /// Whether TSA signature, digest and policy commitments are cryptographically valid.
    pub cryptographically_valid: bool,
    /// Whether the TSA signer is caller-trusted.
    pub trusted: bool,
    /// Whether an expected request matched the token; false when no expected request was supplied.
    pub request_matched: bool,
    /// Whether the token satisfies freshness and future-skew constraints.
    pub fresh: bool,
    /// Timestamp authority identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsa_id: Option<String>,
    /// TSA signer fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_id: Option<String>,
    /// Timestamp asserted by the TSA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    /// Digest and scope covered by the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<TSADigestV3>,
    /// TSA-declared accuracy in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accuracy_ms: Option<u64>,
    /// Independent caller-trust result for the TSA signer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_evaluation: Option<crate::core::trust::TrustEvaluation>,
    /// Explanation for an unsuccessful check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// JSON representation of a V3 multi-signature envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MultiSigEnvelopeV3JSON {
    /// Envelope schema version, fixed to 3.
    pub version: u8,
    /// Issuer-selected algorithm profile, sorted canonically.
    pub alg: Vec<String>,
    /// Issuer-authenticated signer and algorithm policy.
    pub policy: EnvelopePolicyV3,
    /// Ordered immutable signer records.
    pub signatures: Vec<MajikSignatureV3JSON>,
    /// Optional authenticated snapshot seal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<EnvelopeSealV3>,
}

/// Caller-controlled options for constructing a V3 signature record.
#[derive(Debug, Clone)]
pub struct SignOptionsV3 {
    /// Explicit signature algorithm set; defaults are supplied by the handler.
    pub algorithms: Option<Vec<String>>,
    /// Content digest algorithm; defaults to SHA-256.
    pub hash_algorithm: Option<HashAlgorithmId>,
    /// Optional signed content-type metadata.
    pub content_type: Option<String>,
    /// Optional timestamp override.
    pub timestamp: Option<String>,
    /// Optional expiry timestamp.
    pub valid_until: Option<String>,
    /// Mandatory issuer-authenticated envelope policy commitment.
    pub policy_hash: MajikHash,
    /// Optional file-revision-chain commitment.
    pub version_chain_hash: Option<MajikHash>,
    /// Optional SignRoom context commitment.
    pub session_context_hash: Option<MajikHash>,
    /// Optional hash of the immediately preceding immutable V3 signature record.
    pub previous_signature_hash: Option<MajikHash>,
}

/// Cryptographic result for one V3 signature record.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationResultV3 {
    /// Whether all cryptographic checks for this record succeeded.
    pub valid: bool,
    /// Signer fingerprint from the record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_id: Option<String>,
    /// Content digest carried by the record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<MajikHashJSON>,
    /// Issuer policy commitment carried by the record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<MajikHashJSON>,
    /// Signature algorithms evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithms: Option<Vec<String>>,
    /// Signing timestamp.
    #[serde(default)]
    pub timestamp: String,
    /// Signed content-type metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Whether the record has expired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expired: Option<bool>,
    /// Algorithm lifecycle evaluations, added by the V3 policy integration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub algorithm_policy: Vec<String>,
    /// Explanation for an unsuccessful or incomplete result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Outcome of checking the policy commitment against canonical policy data.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyIntegrityV3 {
    /// Whether the stored policy and signed digest are consistent.
    pub valid: bool,
    /// Recomputed policy digest, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<MajikHashJSON>,
    /// Fingerprint of the policy issuer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_signer_id: Option<String>,
    /// Explanation for a policy-integrity failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Result of required-signer and quorum evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyEvaluationV3 {
    /// Whether cryptographic policy constraints are satisfied.
    pub satisfied: bool,
    /// Whether all policy constraints are satisfied by caller-trusted identities.
    pub trusted_satisfied: bool,
    /// Required signer identities.
    #[serde(default)]
    pub required_signers: Vec<String>,
    /// Required signers absent from the envelope.
    #[serde(default)]
    pub missing_required_signers: Vec<String>,
    /// Required signers not resolved as caller-trusted.
    #[serde(default)]
    pub missing_trusted_required_signers: Vec<String>,
    /// Configured minimum signer count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_signers: Option<usize>,
    /// Number of unique cryptographically verified signers.
    pub verified_signer_count: usize,
    /// Number of unique caller-trusted signers.
    pub trusted_signer_count: usize,
    /// Whether the cryptographic signer count meets quorum.
    pub quorum_satisfied: bool,
    /// Whether the caller-trusted signer count meets quorum.
    pub trusted_quorum_satisfied: bool,
    /// Explanation for a cryptographic policy failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Explanation for a trust-policy failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_reason: Option<String>,
}

/// Cryptographic and trust result for an authenticated V3 envelope seal.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SealVerificationV3 {
    /// Whether the seal is valid and satisfies its configured requirements.
    pub valid: bool,
    /// Whether the seal signature and snapshot commitment are cryptographically valid.
    pub cryptographically_valid: bool,
    /// Whether the sealer identity is caller-trusted.
    pub trusted: bool,
    /// Fingerprint of the sealer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_by: Option<String>,
    /// Timestamp from the seal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    /// Snapshot digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_hash: Option<MajikHashJSON>,
    /// Explanation for a seal failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Where a verification operation obtained a signer's public keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignerKeySourceV3 {
    /// Public keys were supplied by the caller's trusted signer descriptor.
    Caller,
    /// Public keys were read from the untrusted envelope.
    Embedded,
}

/// Cryptographic and trust outcome for one envelope signer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvelopeSignatureResultV3 {
    /// Cryptographic result for this signature record.
    pub verification: VerificationResultV3,
    /// Whether the signer identity was resolved as caller-trusted.
    pub trusted: bool,
    /// Source of the public keys used during verification.
    pub key_source: SignerKeySourceV3,
    /// Caller-owned signer identity and key lifecycle decision.
    pub trust_evaluation: crate::core::trust::TrustEvaluation,
    /// Caller-owned algorithm lifecycle decisions.
    pub algorithm_policy: Vec<crate::core::algorithm_policy::SignatureAlgorithmPolicyEvaluation>,
    /// Verification result for the attached V3 timestamp token, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_verification: Option<TSAVerificationResultV3>,
}

/// Combined envelope verification outcome with separate trust, policy, content and seal results.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeVerificationV3 {
    /// Whether every required cryptographic, trust and policy check succeeded.
    pub valid: bool,
    /// Whether the cryptographic signature and commitment checks succeeded.
    pub cryptographically_valid: bool,
    /// Whether every present timestamp token is trusted.
    pub timestamp_trust_satisfied: bool,
    /// Number of timestamp tokens encountered.
    pub timestamp_count: usize,
    /// Number of trusted timestamp tokens.
    pub trusted_timestamp_count: usize,
    /// Whether original content bytes were supplied and checked.
    pub content_verified: bool,
    /// Verification mode: original content or digest commitment only.
    pub verification_mode: String,
    /// Whether signer identities meet caller trust requirements.
    pub trusted: bool,
    /// Per-signer verification outcomes.
    #[serde(default)]
    pub results: Vec<EnvelopeSignatureResultV3>,
    /// Policy-integrity result.
    pub policy_integrity: PolicyIntegrityV3,
    /// Required-signer and quorum result.
    pub policy_evaluation: PolicyEvaluationV3,
    /// Authenticated-seal result.
    pub seal_integrity: SealVerificationV3,
    /// Caller-owned identity and key-lifecycle evaluation for the sealer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealer_trust_evaluation: Option<crate::core::trust::TrustEvaluation>,
    /// Whether immediate-predecessor links match envelope signature order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_order_integrity: Option<bool>,
    /// Whether the issuer policy matches a caller-pinned expected hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_policy_hash_matches: Option<bool>,
    /// Explanation for unsuccessful envelope verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Caller-controlled record-verification requirements.
#[derive(Debug, Clone, Default)]
pub struct VerifyOptionsV3 {
    /// Evaluation time override.
    pub now: Option<jiff::Timestamp>,
}

/// Caller-provided trust expectations and policy requirements for V3 verification.
#[derive(Debug, Clone, Default)]
pub struct VerifyEnvelopeOptionsV3 {
    /// Original content bytes whose digest must match every record.
    pub content: Option<Vec<u8>>,
    /// Optional caller-owned signer identity and key-lifecycle provider.
    pub trust_provider: Option<std::sync::Arc<dyn crate::core::trust::TrustProvider>>,
    /// Optional caller-owned algorithm lifecycle provider.
    pub algorithm_policy_provider:
        Option<std::sync::Arc<dyn crate::core::algorithm_policy::SignatureAlgorithmPolicyProvider>>,
    /// Caller-trusted timestamp authority signer descriptor.
    pub expected_tsa: Option<ExpectedSignerV3>,
    /// Require every envelope participant to carry a trusted signature-scope timestamp.
    pub require_trusted_timestamps: bool,
    /// Maximum timestamp-token age in milliseconds.
    pub max_timestamp_age_ms: Option<u64>,
    /// Maximum timestamp future skew in milliseconds; defaults to zero.
    pub max_timestamp_future_skew_ms: Option<u64>,
    /// Caller-sourced signer descriptors.
    pub expected_signers: Vec<ExpectedSignerV3>,
    /// Caller-sourced expected sealer identity.
    pub expected_sealer: Option<ExpectedSignerV3>,
    /// Whether embedded-only signer keys may be used for cryptographic checking.
    pub allow_embedded_signers: bool,
    /// Require each signer to resolve through caller-owned trust.
    pub require_trusted_signers: Option<bool>,
    /// Require a seal to be present.
    pub require_sealed: bool,
    /// Expected issuer-policy digest pinned by the caller.
    pub expected_policy_hash: Option<MajikHashJSON>,
    /// Require a caller-trusted sealer.
    pub require_trusted_sealer: bool,
    /// Additional required signer identities.
    pub required_signers: Vec<String>,
    /// Optional caller-trusted quorum override.
    pub quorum: Option<EnvelopeQuorumV3>,
    /// Evaluation time override.
    pub now: Option<jiff::Timestamp>,
}
