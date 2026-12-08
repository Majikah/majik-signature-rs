//! Version-2 signature and envelope wire contracts.
//!
//! These are separate from the V1 structures in core::types. V2 digests are
//! algorithm-tagged, public keys are associated with namespaced algorithm IDs,
//! and each record carries one signature entry per selected algorithm.

use serde::{Deserialize, Serialize};

use crate::core::hash_agility::{HashAlgorithmId, MajikHash, MajikHashJSON};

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
        use majik_key::KeyId;
        use crate::core::hash::bytes_to_base64;

        let mut ids = algorithms.to_vec();
        ids.sort();
        ids.dedup();
        let mut keys = Vec::with_capacity(ids.len());

        for id in ids {
            let key_id = match id.as_str() {
                "classic:ed25519" => KeyId::Ed25519,
                "pq:ml-dsa-87" => KeyId::MlDsa87,
                _ => {
                    return Err(crate::core::errors::MajikSignatureError::validation(
                        format!("No Rust signature key adapter is registered for {id}"),
                        Some("algorithms"),
                    ));
                }
            };
            let public_key = key.get_public_key(key_id).map_err(|error| {
                crate::core::errors::MajikSignatureError::key_with_cause(
                    format!("Failed to read trusted public key for {id}"),
                    error,
                )
            })?;
            keys.push(SignerKeyEntry {
                id,
                public_key: bytes_to_base64(&public_key),
            });
        }

        Ok(Self {
            signer_id: key.fingerprint().to_string(),
            keys,
        })
    }
}

/// Supported hash choices for V2 signing.
pub type V2HashAlgorithm = HashAlgorithmId;
