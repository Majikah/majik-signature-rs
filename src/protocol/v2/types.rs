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
    pub id: String,
    pub public_key: String,
}

/// One algorithm-specific signature over the same canonical V2 payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignatureEntry {
    pub alg: String,
    pub signature: String,
}

/// Authoritative verification input. Do not construct this from an untrusted
/// signature record; obtain the key set from an independent trust source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpectedSignerV2 {
    pub signer_id: String,
    pub keys: Vec<SignerKeyEntry>,
}

/// V2 per-signer signature record wire model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikSignatureV2JSON {
    pub version: u8,
    pub payload_version: u8,
    pub signer_id: String,
    pub keys: Vec<SignerKeyEntry>,
    pub content_hash: MajikHashJSON,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub timestamp: String,
    pub signatures: Vec<SignatureEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowlist_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_chain_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_context_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsa: Option<Box<MajikTimestampV2>>,
}

/// Compact V2 signature without embedded public keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikSignatureCompactV2JSON {
    pub v: u8,
    pub payload_version: u8,
    pub signer_id: String,
    pub content_hash: MajikHashJSON,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub timestamp: String,
    pub signatures: Vec<SignatureEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowlist_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_chain_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_context_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<MajikHashJSON>,
}

/// Caller-controlled V2 signing options.
#[derive(Debug, Clone, Default)]
pub struct SignOptionsV2 {
    /// Defaults to Ed25519 plus ML-DSA-87. Explicit lists are never augmented.
    pub algorithms: Option<Vec<String>>,
    /// Defaults to SHA-256.
    pub hash_algorithm: Option<HashAlgorithmId>,
    pub content_type: Option<String>,
    pub timestamp: Option<String>,
    pub valid_until: Option<String>,
    pub allowlist_hash: Option<MajikHash>,
    pub version_chain_hash: Option<MajikHash>,
    pub session_context_hash: Option<MajikHash>,
    pub policy_hash: Option<MajikHash>,
}

/// Result of verifying one V2 signature record.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationResultV2 {
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithms: Option<Vec<String>>,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expired: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
    pub issuer_signer_id: String,
    pub signers: EnvelopeSignerRuleV2,
    pub algorithms: EnvelopeAlgorithmRuleV2,
}

/// V2 policy settings supplied before the first signature is created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvelopePolicyOptionsV2 {
    pub signers: EnvelopeSignerRuleV2,
    pub algorithms: EnvelopeAlgorithmRuleV2,
}

/// Compatibility alias for the read-only policy representation.
pub type EnvelopePolicyDataV2 = EnvelopePolicyV2;

/// Result of validating a V2 issuer policy and its signed commitment.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyIntegrityV2 {
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_signer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_algorithms: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Algorithm-agile revision history record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileVersionV2 {
    /// Canonical revision-link payload version.
    pub hash_version: u8,
    pub version: u64,
    pub timestamp: String,
    pub content_hash: MajikHashJSON,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Caller-supplied revision fields; the builder assigns the canonical hash version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileVersionV2Input {
    pub version: u64,
    pub timestamp: String,
    pub content_hash: MajikHashJSON,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version_hash: Option<MajikHashJSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Algorithm-agile integrity seal for a complete V2 envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvelopeSealV2 {
    pub hash: MajikHashJSON,
    pub timestamp: String,
    pub sealed_by: String,
    /// Retains the canonical payload version when migrating a V1 seal.
    pub payload_version: u8,
}

/// Chain-anchor metadata bound to a V2 envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChainAnchorV2 {
    pub version: u8,
    pub id: String,
    pub chain: String,
    pub network: String,
    pub digest: MajikHashJSON,
    pub memo: String,
    pub tx_signature: String,
    /// None serializes as explicit JSON null, matching the TypeScript wire model.
    pub slot: Option<u64>,
    pub block_time: Option<u64>,
    pub confirmed_at: Option<String>,
    pub status: crate::anchor::types::MajikChainAnchorStatus,
}

/// V2 multi-signature envelope JSON wire model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MultiSigEnvelopeV2JSON {
    pub version: u8,
    /// Sorted union of the algorithms present in all signature records.
    pub alg: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<EnvelopePolicyDataV2>,
    pub signatures: Vec<MajikSignatureV2JSON>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<EnvelopeSealV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_anchors: Option<Vec<ChainAnchorV2>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_versions: Option<Vec<FileVersionV2>>,
}

// ─── V2 timestamp authority contracts ───────────────────────────────────────

/// Algorithm-tagged TSA digest with an optional content/signature scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TsaDigestV2 {
    #[serde(flatten)]
    pub hash: MajikHashJSON,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<TsaDigestScope>,
}

/// Timestamp-authority identity included in a V2 signed TSA payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TsaIdentityV2 {
    pub id: String,
    pub signer_fingerprint: String,
}

/// V2 TSA-signed payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikTsaPayloadV2 {
    pub digest: TsaDigestV2,
    pub nonce: String,
    pub timestamp: String,
    pub tsa: TsaIdentityV2,
}

/// Digest request issued to an algorithm-agile V2 timestamp authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikTsaRequestV2 {
    pub digest: TsaDigestV2,
}

/// Result of validating a V2 TSA token. Self-consistency and trust remain distinct.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TsaVerificationResultV2 {
    pub valid: bool,
    pub trusted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsa_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<TsaDigestV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Options for issuing a V2 TSA token.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignTsaOptionsV2 {
    pub timestamp: Option<String>,
    pub nonce: Option<String>,
    pub id: Option<String>,
    pub algorithms: Option<Vec<String>>,
    pub hash_algorithm: Option<HashAlgorithmId>,
}

/// V2 timestamp token; payload version is retained for migrated legacy timestamps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikTimestampV2 {
    pub version: u8,
    pub payload_version: u8,
    pub id: String,
    pub payload: MajikTsaPayloadV2,
    pub signature: Box<MajikSignatureV2JSON>,
}

// ─── V2 SignRoom session workflow contracts ───────────────────────────────────

/// Options for producing a V2 session-bound signature over content bytes.
#[derive(Debug, Clone)]
pub struct SessionFileSignOptionsV2 {
    pub session_context: MajikSessionSigningContext,
    pub algorithms: Option<Vec<String>>,
    pub hash_algorithm: Option<HashAlgorithmId>,
    pub content_type: Option<String>,
    pub timestamp: Option<String>,
    pub mime_type: Option<String>,
    pub valid_until: Option<String>,
    pub policy: Option<EnvelopePolicyOptionsV2>,
    pub expected_signers: Option<Vec<ExpectedSignerV2>>,
    pub existing_envelope: Option<crate::protocol::v2::embed::EnvelopeInputV2>,
    pub file_version: Option<FileVersionV2Input>,
    pub message: Option<String>,
    pub tsa: Option<MajikTimestampV2>,
    pub trusted_tsa_signer: Option<ExpectedSignerV2>,
}

/// Caller-provided trust and authoritative context data for V2 session verification.
#[derive(Debug, Clone, Default)]
pub struct SessionFileVerifyOptionsV2 {
    pub expected_session_contexts: std::collections::HashMap<String, MajikSessionSigningContext>,
    pub expected_signer_public_keys: std::collections::HashMap<String, ExpectedSignerV2>,
    pub mime_type: Option<String>,
    pub now: Option<jiff::Timestamp>,
    pub trusted_tsa_public_keys: Option<ExpectedSignerV2>,
    pub require_tsa: Option<bool>,
    pub require_trusted_tsa: Option<bool>,
}

/// TSA verification result associated with one V2 session participant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFileTsaVerificationResultV2 {
    pub signer_id: String,
    pub present: bool,
    pub valid: bool,
    pub trusted: bool,
    pub reason: Option<String>,
}

/// Aggregate V2 SignRoom session verification result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFileVerificationResultV2 {
    pub valid: bool,
    pub results: Vec<VerificationResultV2>,
    pub tsa_results: Vec<SessionFileTsaVerificationResultV2>,
    pub policy_integrity: PolicyIntegrityV2,
    pub version_chain_integrity: IntegrityResultV2,
    pub seal_integrity: IntegrityResultV2,
    pub reason: Option<String>,
}

/// Shared validity/reason shape used for envelope policy, revision, and seal checks.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrityResultV2 {
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}
