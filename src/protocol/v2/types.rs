//! Version-2 signature and envelope wire contracts.
//!
//! These are separate from the V1 structures in core::types. V2 digests are
//! algorithm-tagged, public keys are associated with namespaced algorithm IDs,
//! and each record carries one signature entry per selected algorithm.

use serde::{Deserialize, Serialize};

use crate::core::hash::{HashAlgorithmId, MajikHash, MajikHashJSON};
use crate::core::session_context::MajikSessionSigningContext;
use crate::protocol::v1::types::TsaDigestScope;

/// Public key bytes associated with one signature algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignerKeyEntry {
    /// Namespaced Majik Key algorithm identifier for this public key (for example, `classic:ed25519`).
    pub id: String,
    /// Base64-encoded public key bytes for the algorithm identified by `id`.
    pub public_key: String,
}

/// One algorithm-specific signature over the same canonical V2 payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignatureEntry {
    /// Namespaced signature algorithm identifier used to produce this entry.
    pub alg: String,
    /// Base64-encoded signature bytes over the record's canonical payload.
    pub signature: String,
}

/// Authoritative verification input. Do not construct this from an untrusted
/// signature record; obtain the key set from an independent trust source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpectedSignerV2 {
    /// Stable Majik Key fingerprint identifying the signer independently of the signature record.
    pub signer_id: String,
    /// Trusted public keys supplied by the caller, paired with their algorithm identifiers.
    pub keys: Vec<SignerKeyEntry>,
}

/// V2 per-signer signature record wire model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikSignatureV2JSON {
    /// Logical signature-record schema version. This is distinct from `payload_version`.
    pub version: u8,
    /// Version of the canonical signing-payload rules used by this record.
    pub payload_version: u8,
    /// Stable Majik Key fingerprint of the signer.
    pub signer_id: String,
    /// Public-key entries corresponding to the algorithms used by this signer.
    pub keys: Vec<SignerKeyEntry>,
    /// Algorithm-tagged digest of the original content bytes, before any file embedding.
    pub content_hash: MajikHashJSON,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional content-type hint recorded as signed metadata.
    pub content_type: Option<String>,
    /// Canonical timestamp associated with this signing operation.
    pub timestamp: String,
    /// Algorithm-specific signatures over the same canonical payload.
    pub signatures: Vec<SignatureEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional digest committing the signer to an allowed-signer list.
    pub allowlist_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional expiry instant after which verification reports the record as expired.
    pub valid_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional digest committing the signer to the current file-revision chain.
    pub version_chain_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional digest binding the signature to a SignRoom session context.
    pub session_context_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional digest committing the signer to the immutable V2 envelope policy.
    pub policy_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional timestamp-authority token attached to this signature record.
    pub tsa: Option<Box<MajikTimestampV2>>,
}

/// Compact V2 signature without embedded public keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikSignatureCompactV2JSON {
    /// Compact-record format version discriminator.
    pub v: u8,
    /// Canonical signing-payload version retained when compacting the record.
    pub payload_version: u8,
    /// Stable Majik Key fingerprint of the signer.
    pub signer_id: String,
    /// Algorithm-tagged digest of the signed content.
    pub content_hash: MajikHashJSON,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional signed content-type hint.
    pub content_type: Option<String>,
    /// Canonical timestamp associated with the signature.
    pub timestamp: String,
    /// Algorithm-specific signatures; public keys are omitted from the compact form.
    pub signatures: Vec<SignatureEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional digest committing the signer to an allowed-signer list.
    pub allowlist_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional expiry instant retained from the full record.
    pub valid_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional file-revision-chain commitment retained from the full record.
    pub version_chain_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional SignRoom session-context commitment retained from the full record.
    pub session_context_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional envelope-policy commitment retained from the full record.
    pub policy_hash: Option<MajikHashJSON>,
}

/// Caller-controlled V2 signing options.
#[derive(Debug, Clone, Default)]
pub struct SignOptionsV2 {
    /// Defaults to Ed25519 plus ML-DSA-87. Explicit lists are never augmented.
    pub algorithms: Option<Vec<String>>,
    /// Defaults to SHA-256.
    pub hash_algorithm: Option<HashAlgorithmId>,
    /// Optional content-type metadata to bind into the canonical payload.
    pub content_type: Option<String>,
    /// Optional timestamp override. When omitted, the implementation supplies the current timestamp.
    pub timestamp: Option<String>,
    /// Optional expiry timestamp to bind into the signature.
    pub valid_until: Option<String>,
    /// Optional precomputed hash of the signer allowlist to bind into the payload.
    pub allowlist_hash: Option<MajikHash>,
    /// Optional precomputed hash of the file-revision chain to bind into the payload.
    pub version_chain_hash: Option<MajikHash>,
    /// Optional SignRoom context commitment to bind into the payload.
    pub session_context_hash: Option<MajikHash>,
    /// Optional immutable envelope-policy commitment to bind into the payload.
    pub policy_hash: Option<MajikHash>,
}

/// Result of verifying one V2 signature record.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationResultV2 {
    /// Whether all required cryptographic checks for this record succeeded.
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Signer fingerprint from the verified record, when available.
    pub signer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Content digest carried by the record, when available.
    pub content_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Signature algorithms evaluated for this record, when available.
    pub algorithms: Option<Vec<String>>,
    #[serde(default)]
    /// Timestamp associated with the record; empty when not available.
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional content-type metadata from the record.
    pub content_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Whether the record failed because its `valid_until` instant has passed.
    pub expired: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Human-readable explanation when verification is unsuccessful or incomplete.
    pub reason: Option<String>,
}

impl ExpectedSignerV2 {
    /// Build a trusted signer input from a MajikKey held by the caller.
    /// This is a convenience extractor, not a trust-establishment operation.
    pub fn from_majik_key(
        key: &majik_key::MajikKey,
        algorithms: &[String],
    ) -> crate::core::errors::MajikSignatureResult<Self> {
        use crate::core::hash::bytes_to_base64;
        use crate::core::signature::SignatureHandlerRegistry;
        use majik_key::KeyId;

        let mut ids = algorithms.to_vec();
        ids.sort();
        ids.dedup();
        let mut keys = Vec::with_capacity(ids.len());

        for id in ids {
            SignatureHandlerRegistry::require(&id)?;
            let key_id = KeyId::parse(&id).ok_or_else(|| {
                crate::core::errors::MajikSignatureError::validation(
                    format!("No Majik Key identifier is registered for {id}"),
                    Some("algorithms"),
                )
            })?;
            let public_key = key.get_public_key(key_id).map_err(|error| {
                crate::core::errors::MajikSignatureError::key_with_cause(
                    format!("Failed to read trusted public key for {id}"),
                    error,
                )
            })?;
            keys.push(SignerKeyEntry { id, public_key: bytes_to_base64(&public_key) });
        }

        Ok(Self { signer_id: key.fingerprint().to_string(), keys })
    }
}

/// Supported hash choices for V2 signing.
pub type V2HashAlgorithm = HashAlgorithmId;

// ─── V2 envelope policy / envelope contracts ────────────────────────────────

/// Tracks whether a variant-specific field was present. Unlike `Option<T>`,
/// an explicit JSON `null` is not treated as the same thing as an omitted field.
struct Present<T>(Option<T>);

impl<T> Default for Present<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Present<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        T::deserialize(deserializer).map(|value| Self(Some(value)))
    }
}

/// Who may append a signer to a V2 envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum EnvelopeSignerRuleV2 {
    /// Any signer with an accepted algorithm profile may append.
    Open,
    /// Only the listed signer identities and complete key sets may append.
    Allowlist {
        #[serde(rename = "allowedSigners")]
        allowed_signers: Vec<ExpectedSignerV2>,
    },
}

impl<'de> Deserialize<'de> for EnvelopeSignerRuleV2 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct StrictSignerRule {
            mode: String,
            #[serde(default)]
            allowed_signers: Present<Vec<ExpectedSignerV2>>,
        }

        let value = StrictSignerRule::deserialize(deserializer)?;
        match (value.mode.as_str(), value.allowed_signers.0) {
            ("open", None) => Ok(Self::Open),
            ("open", Some(_)) => {
                Err(serde::de::Error::custom("Open signer policy must not contain allowedSigners"))
            }
            ("allowlist", Some(allowed_signers)) => Ok(Self::Allowlist { allowed_signers }),
            ("allowlist", None) => Err(serde::de::Error::missing_field("allowedSigners")),
            _ => Err(serde::de::Error::unknown_variant(&value.mode, &["open", "allowlist"])),
        }
    }
}

/// Which registered signature algorithms may be used by envelope signers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum EnvelopeAlgorithmRuleV2 {
    /// Every signer must use the issuer's exact algorithm set.
    Issuer,
    /// Every signer may use a subset of this registered algorithm allowlist.
    Allowlist {
        #[serde(rename = "allowedAlgorithms")]
        allowed_algorithms: Vec<String>,
    },
    /// Any registered algorithm set may be used.
    Open,
}

impl<'de> Deserialize<'de> for EnvelopeAlgorithmRuleV2 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct StrictAlgorithmRule {
            mode: String,
            #[serde(default)]
            allowed_algorithms: Present<Vec<String>>,
        }

        let value = StrictAlgorithmRule::deserialize(deserializer)?;
        match (value.mode.as_str(), value.allowed_algorithms.0) {
            ("issuer", None) => Ok(Self::Issuer),
            ("issuer", Some(_)) => {
                Err(serde::de::Error::custom("Issuer algorithm policy must not contain allowedAlgorithms"))
            }
            ("open", None) => Ok(Self::Open),
            ("open", Some(_)) => {
                Err(serde::de::Error::custom("Open algorithm policy must not contain allowedAlgorithms"))
            }
            ("allowlist", Some(allowed_algorithms)) => Ok(Self::Allowlist { allowed_algorithms }),
            ("allowlist", None) => Err(serde::de::Error::missing_field("allowedAlgorithms")),
            _ => Err(serde::de::Error::unknown_variant(&value.mode, &["issuer", "allowlist", "open"])),
        }
    }
}

/// Complete issuer-authenticated V2 envelope policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvelopePolicyV2 {
    /// Policy schema version: 1 for the current policy; 0 for legacy allowlist policy.
    pub version: u8,
    /// Fingerprint of the signer that established this policy.
    pub issuer_signer_id: String,
    /// Rule determining which signer identities may append records.
    pub signers: EnvelopeSignerRuleV2,
    /// Rule determining which signature algorithms envelope participants may use.
    pub algorithms: EnvelopeAlgorithmRuleV2,
}

/// V2 policy settings supplied before the first signature is created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvelopePolicyOptionsV2 {
    /// Signer-authorization rule to establish when creating the envelope.
    pub signers: EnvelopeSignerRuleV2,
    /// Algorithm-authorization rule to establish when creating the envelope.
    pub algorithms: EnvelopeAlgorithmRuleV2,
}

/// Compatibility alias for the read-only policy representation.
pub type EnvelopePolicyDataV2 = EnvelopePolicyV2;

/// Result of validating a V2 issuer policy and its signed commitment.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyIntegrityV2 {
    /// Whether the stored policy and its cryptographic commitment are internally consistent.
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Policy schema version, when policy metadata is present.
    pub policy_version: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Fingerprint of the policy issuer, when available.
    pub issuer_signer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Algorithms used by the issuer's signature, when available.
    pub issuer_algorithms: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Explanation for a policy-integrity failure or unavailable policy.
    pub reason: Option<String>,
}

/// Algorithm-agile revision history record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileVersionV2 {
    /// Canonical revision-link payload version.
    pub hash_version: u8,
    /// One-based revision sequence number.
    pub version: u64,
    /// Canonical UTC timestamp at which this revision was created.
    pub timestamp: String,
    /// Digest of the document bytes for this revision.
    pub content_hash: MajikHashJSON,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Digest of the preceding revision entry; absent for the first revision.
    pub previous_version_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional signer fingerprint associated with this revision.
    pub created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional human-readable description of the revision.
    pub message: Option<String>,
}

/// Caller-supplied revision fields; the builder assigns the canonical hash version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileVersionV2Input {
    /// One-based revision sequence number supplied for validation.
    pub version: u64,
    /// Canonical UTC timestamp supplied for the revision.
    pub timestamp: String,
    /// Digest of the document bytes for the proposed revision.
    pub content_hash: MajikHashJSON,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Digest of the preceding revision entry; absent for the first revision.
    pub previous_version_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional signer fingerprint to associate with this revision.
    pub created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional human-readable description of the revision.
    pub message: Option<String>,
}

/// Algorithm-agile integrity seal for a complete V2 envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvelopeSealV2 {
    /// Algorithm-tagged digest committing to the complete sealed envelope.
    pub hash: MajikHashJSON,
    /// Timestamp at which the envelope was sealed.
    pub timestamp: String,
    /// Signer fingerprint or identifier recorded as the sealer.
    pub sealed_by: String,
    /// Retains the canonical payload version when migrating a V1 seal.
    pub payload_version: u8,
}

/// Chain-anchor metadata bound to a V2 envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChainAnchorV2 {
    /// Version of the chain-anchor metadata record.
    pub version: u8,
    /// Application-level identifier for this anchor.
    pub id: String,
    /// Blockchain or ledger name used for the external commitment.
    pub chain: String,
    /// Network identifier on which the transaction was confirmed.
    pub network: String,
    /// Digest committed to by the external transaction.
    pub digest: MajikHashJSON,
    /// Canonical memo or commitment text included in the transaction.
    pub memo: String,
    /// Transaction identifier returned by the chain or provider.
    pub tx_signature: String,
    /// None serializes as explicit JSON null, matching the TypeScript wire model.
    pub slot: Option<u64>,
    /// Optional block timestamp reported by the chain.
    pub block_time: Option<u64>,
    /// Optional application timestamp recording confirmation.
    pub confirmed_at: Option<String>,
    /// Confirmation state recorded for this anchor.
    pub status: crate::anchor::types::MajikChainAnchorStatus,
}

/// V2 multi-signature envelope JSON wire model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MultiSigEnvelopeV2JSON {
    /// Logical V2 envelope schema version.
    pub version: u8,
    /// Sorted union of the algorithms present in all signature records.
    pub alg: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional signer and algorithm policy governing later participants.
    pub policy: Option<EnvelopePolicyDataV2>,
    /// Per-signer signature records in the envelope.
    pub signatures: Vec<MajikSignatureV2JSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional integrity seal over the envelope state.
    pub seal: Option<EnvelopeSealV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional external chain-anchor records associated with the envelope seal.
    pub chain_anchors: Option<Vec<ChainAnchorV2>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional ordered revision history for visually-mutating signing workflows.
    pub file_versions: Option<Vec<FileVersionV2>>,
}

// ─── V2 timestamp authority contracts ───────────────────────────────────────

/// Algorithm-tagged TSA digest with an optional content/signature scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TsaDigestV2 {
    #[serde(flatten)]
    /// Algorithm-tagged digest attested to by the timestamp authority.
    pub hash: MajikHashJSON,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional scope describing whether the digest commits to content or a signer record.
    pub scope: Option<TsaDigestScope>,
}

/// Timestamp-authority identity included in a V2 signed TSA payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TsaIdentityV2 {
    /// Stable identifier for the timestamp authority.
    pub id: String,
    /// Majik Key fingerprint of the timestamp authority's signing key.
    pub signer_fingerprint: String,
}

/// V2 TSA-signed payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikTsaPayloadV2 {
    /// Digest and scope being attested to by the timestamp authority.
    pub digest: TsaDigestV2,
    /// Request nonce bound into the timestamp token.
    pub nonce: String,
    /// Timestamp asserted by the authority.
    pub timestamp: String,
    /// Timestamp-authority identity included in the signed payload.
    pub tsa: TsaIdentityV2,
}

/// Digest request issued to an algorithm-agile V2 timestamp authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikTsaRequestV2 {
    /// Digest request to be signed by the timestamp authority.
    pub digest: TsaDigestV2,
}

/// Result of validating a V2 TSA token. Self-consistency and trust remain distinct.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TsaVerificationResultV2 {
    /// Whether the token's payload and signature are cryptographically valid.
    pub valid: bool,
    /// Whether the token was verified against an independently supplied trusted TSA key.
    pub trusted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Timestamp-authority identifier, when available.
    pub tsa_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Fingerprint of the TSA signing key, when available.
    pub signer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Timestamp asserted by the authority, when available.
    pub timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Digest and scope covered by the token, when available.
    pub digest: Option<TsaDigestV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Explanation for an invalid or untrusted token.
    pub reason: Option<String>,
}

/// Options for issuing a V2 TSA token.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignTsaOptionsV2 {
    /// Optional timestamp override for token issuance.
    pub timestamp: Option<String>,
    /// Optional request nonce; generate or validate nonces according to the surrounding TSA protocol.
    pub nonce: Option<String>,
    /// Optional timestamp-authority identifier override.
    pub id: Option<String>,
    /// Signature algorithms used by the TSA signer. Defaults to the crate profile.
    pub algorithms: Option<Vec<String>>,
    /// Hash algorithm used for the TSA digest when constructing the token.
    pub hash_algorithm: Option<HashAlgorithmId>,
}

/// V2 timestamp token; payload version is retained for migrated legacy timestamps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikTimestampV2 {
    /// Timestamp-token schema version.
    pub version: u8,
    /// Canonical TSA payload version used by the token.
    pub payload_version: u8,
    /// Timestamp-token identifier.
    pub id: String,
    /// Timestamp-authority payload covered by the TSA signature.
    pub payload: MajikTsaPayloadV2,
    /// V2 signature record authenticating the timestamp payload.
    pub signature: Box<MajikSignatureV2JSON>,
}

// ─── V2 SignRoom session workflow contracts ───────────────────────────────────

/// Options for producing a V2 session-bound signature over content bytes.
#[derive(Debug, Clone)]
pub struct SessionFileSignOptionsV2 {
    /// Authoritative session, challenge, and policy context committed by the signer.
    pub session_context: MajikSessionSigningContext,
    /// Optional signature algorithm set for this participant.
    pub algorithms: Option<Vec<String>>,
    /// Optional hash algorithm for the document digest.
    pub hash_algorithm: Option<HashAlgorithmId>,
    /// Optional content-type metadata bound into the signature.
    pub content_type: Option<String>,
    /// Optional signing timestamp override.
    pub timestamp: Option<String>,
    /// Optional MIME type used to select a file-format handler.
    pub mime_type: Option<String>,
    /// Optional expiry timestamp for this participant's signature.
    pub valid_until: Option<String>,
    /// Optional envelope policy to establish when creating the envelope.
    pub policy: Option<EnvelopePolicyOptionsV2>,
    /// Optional signer allowlist to establish for the session envelope.
    pub expected_signers: Option<Vec<ExpectedSignerV2>>,
    /// Existing envelope to extend; accepts a JSON model, parsed envelope, or `.mjksig` bytes.
    pub existing_envelope: Option<crate::protocol::v2::embed::EnvelopeInputV2>,
    /// Optional validated revision entry when this participant changes the document.
    pub file_version: Option<FileVersionV2Input>,
    /// Optional human-readable message associated with this revision or signing step.
    pub message: Option<String>,
    /// Optional timestamp token to attach to this participant's signature.
    pub tsa: Option<MajikTimestampV2>,
    /// Trusted TSA signer descriptor used when validating an attached token.
    pub trusted_tsa_signer: Option<ExpectedSignerV2>,
}

/// Caller-provided trust and authoritative context data for V2 session verification.
#[derive(Debug, Clone, Default)]
pub struct SessionFileVerifyOptionsV2 {
    /// Authoritative session context for each participant, keyed by signer fingerprint.
    pub expected_session_contexts: std::collections::HashMap<String, MajikSessionSigningContext>,
    /// Trusted public-key set for each participant, keyed by signer fingerprint.
    pub expected_signer_public_keys: std::collections::HashMap<String, ExpectedSignerV2>,
    /// Optional MIME type used to select the file-format handler.
    pub mime_type: Option<String>,
    /// Optional verification time override, useful for deterministic expiry checks.
    pub now: Option<jiff::Timestamp>,
    /// Independent trusted public keys used to establish TSA identity.
    pub trusted_tsa_public_keys: Option<ExpectedSignerV2>,
    /// When `Some(true)`, require each applicable participant record to contain a TSA token.
    pub require_tsa: Option<bool>,
    /// When `Some(true)`, require TSA tokens to validate against the supplied trusted TSA keys.
    pub require_trusted_tsa: Option<bool>,
}

/// TSA verification result associated with one V2 session participant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFileTsaVerificationResultV2 {
    /// Fingerprint of the participant whose timestamp is being reported.
    pub signer_id: String,
    /// Whether a TSA token was present on this participant's signature.
    pub present: bool,
    /// Whether the token's signature and payload were valid.
    pub valid: bool,
    /// Whether the TSA token was pinned to an independently trusted TSA key.
    pub trusted: bool,
    /// Explanation for an invalid, absent, or untrusted timestamp.
    pub reason: Option<String>,
}

/// Aggregate V2 SignRoom session verification result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFileVerificationResultV2 {
    /// Whether the session-bound file workflow passed all required checks.
    pub valid: bool,
    /// Cryptographic verification result for each participant signature.
    pub results: Vec<VerificationResultV2>,
    /// Timestamp verification state for each participant.
    pub tsa_results: Vec<SessionFileTsaVerificationResultV2>,
    /// Integrity result for the envelope's signer/algorithm policy.
    pub policy_integrity: PolicyIntegrityV2,
    /// Integrity result for the file-revision chain.
    pub version_chain_integrity: IntegrityResultV2,
    /// Integrity result for the envelope seal.
    pub seal_integrity: IntegrityResultV2,
    /// Explanation for an unsuccessful session verification.
    pub reason: Option<String>,
}

/// Shared validity/reason shape used for envelope policy, revision, and seal checks.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrityResultV2 {
    /// Whether the relevant envelope component passed its integrity check.
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Explanation for an integrity-check failure or unavailable component.
    pub reason: Option<String>,
}

/// Expected signer metadata combined with observed V2 signing state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatoryInfoV2 {
    /// Stable signer fingerprint.
    pub signer_id: String,
    /// Complete algorithm-indexed public-key set.
    pub keys: Vec<SignerKeyEntry>,
    /// Whether this signer has a signature record in the envelope.
    pub has_signed: bool,
    /// Timestamp of the recorded signature, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_at: Option<String>,
}

/// Complete expected/signed/pending breakdown for a V2 envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatoriesResultV2 {
    pub all: Vec<SignatoryInfoV2>,
    pub signed: Vec<SignatoryInfoV2>,
    pub pending: Vec<SignatoryInfoV2>,
}

/// Selects which signatories are included by a V2 inspection helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatoriesFilterV2 {
    All,
    Signed,
    Pending,
}

/// Structural V2 seal metadata. This is not a cryptographic verification result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealInfoV2 {
    pub valid: bool,
    pub hash: MajikHashJSON,
    pub timestamp: String,
    pub sealed_by: String,
}

/// One-call V2 envelope summary for signing-state and integrity inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeInfoV2 {
    pub is_multi_sig: bool,
    pub has_multiple_signatories: bool,
    pub is_sealed: bool,
    pub seal_info: Option<SealInfoV2>,
    pub issuer: Option<SignatoryInfoV2>,
    pub signatories: Option<SignatoriesResultV2>,
    pub allowlist: Option<Vec<ExpectedSignerV2>>,
    pub signature_count: usize,
    pub policy_integrity: PolicyIntegrityV2,
    pub version_chain_integrity: IntegrityResultV2,
    pub seal_integrity: IntegrityResultV2,
}

/// Historical V2 signature result when only its signed commitment can be checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionCommitmentResultV2 {
    #[serde(flatten)]
    pub verification: VerificationResultV2,
    pub commitment_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_version: Option<u64>,
}

/// Tier-1 verification of the latest V2 file revision and historical commitments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChainVerificationV2 {
    pub latest: VerificationResultV2,
    pub history: Vec<RevisionCommitmentResultV2>,
    pub chain_valid: bool,
    pub policy_integrity: PolicyIntegrityV2,
    pub version_chain_integrity: IntegrityResultV2,
    pub seal_integrity: IntegrityResultV2,
}

/// Outcome of checking one archived V2 revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevisionCheckStatusV2 {
    Verified,
    Unmatched,
    ChainBroken,
    SignatureInvalid,
}

/// Result for one entry in an archive-assisted V2 revision check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionCheckResultV2 {
    pub version: u64,
    pub status: RevisionCheckStatusV2,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<MajikHashJSON>,
    /// Whether public keys came from caller-supplied trust or the record itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_source: Option<String>,
}

/// Archive-assisted verification result for an entire V2 revision set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionSetVerificationV2 {
    pub version: u8,
    pub all_valid: bool,
    pub is_complete_set: bool,
    pub results: Vec<RevisionCheckResultV2>,
    pub policy_integrity: PolicyIntegrityV2,
    pub version_chain_integrity: IntegrityResultV2,
    pub seal_integrity: IntegrityResultV2,
}

/// Timestamp source used when comparing V2 signer order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimestampSourceV2 {
    Tsa,
    #[serde(rename = "self-reported")]
    SelfReported,
}

/// Per-signer status in a V2 chronological signing-order check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerOrderStatusV2 {
    pub signer_id: String,
    pub expected_position: usize,
    pub has_signed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_source: Option<TimestampSourceV2>,
}

/// A chronological-order violation between two expected signers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderViolationV2 {
    pub earlier: String,
    pub later: String,
    pub earlier_timestamp: String,
    pub later_timestamp: String,
}

/// Warning when two signer timestamps cannot distinguish chronological order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftTieWarningV2 {
    pub a: String,
    pub b: String,
    pub timestamp: String,
}

/// Result of checking whether a signer may append to a V2 envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanSignResultV2 {
    pub permitted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Result of a V2 policy allowlist membership check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistCheckResultV2 {
    pub permitted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<ExpectedSignerV2>,
}

/// V2 signing-order result with explicit trust and envelope-integrity information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureOrderResultV2 {
    pub valid: bool,
    pub all_expected_signed: bool,
    pub all_valid: bool,
    pub order_respected: bool,
    pub strict: bool,
    pub unexpected_signers: Vec<String>,
    pub pending_signers: Vec<String>,
    pub invalid_signers: Vec<String>,
    pub violations: Vec<OrderViolationV2>,
    pub soft_tie_warnings: Vec<SoftTieWarningV2>,
    pub uses_unattested_timestamp: bool,
    pub untrusted_tsa_signers: Vec<String>,
    pub signers: Vec<SignerOrderStatusV2>,
    pub integrity_valid: bool,
    pub file_content_valid: bool,
    pub latest_key_source: String,
    pub envelope_signatures_valid: bool,
    pub invalid_envelope_signers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}
