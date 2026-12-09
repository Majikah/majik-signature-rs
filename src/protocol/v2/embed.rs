//! V2 raw-content signing and detached-verification operations.
//!
//! Rust counterpart of TypeScript `protocol/v2/embed.ts`. File-format and
//! embedded-envelope orchestration is intentionally kept separate until the
//! V2 envelope CBOR policy/seal wire conversion is implemented. The methods
//! here operate on exact content bytes and use the same algorithm-tagged V2
//! signer records as the TypeScript implementation.

use jiff::Timestamp;
use majik_key::{KeyId, MajikKey};

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::bytes_to_base64;
use crate::core::signature::SignatureHandlerRegistry;
use crate::protocol::v2::signature::MajikSignatureRecordV2;
use crate::protocol::v2::types::{ExpectedSignerV2, SignOptionsV2, SignerKeyEntry, VerificationResultV2};

/// V2 signing helpers for raw content and detached signature records.
pub struct MajikSignatureEmbedV2;

impl MajikSignatureEmbedV2 {
    /// Derive a V2 trusted-signer descriptor from a caller-held Majik Key.
    ///
    /// This only extracts public material; it does not establish trust.
    pub fn expected_signer_from_key(
        key: &MajikKey,
        algorithms: &[String],
    ) -> MajikSignatureResult<ExpectedSignerV2> {
        if key.is_locked() {
            return Err(MajikSignatureError::key(
                "MajikKey is locked. Call unlock() before reading public key material.",
            ));
        }
        let mut keys = Vec::with_capacity(algorithms.len());
        for algorithm in algorithms {
            let info = SignatureHandlerRegistry::require(algorithm)?;
            let key_id = KeyId::parse(algorithm).ok_or_else(|| {
                MajikSignatureError::validation(
                    format!("No Majik Key identifier is registered for {algorithm}"),
                    Some("alg"),
                )
            })?;
            let public_key = key.get_public_key(key_id).map_err(|error| {
                MajikSignatureError::key_with_cause(
                    format!("Failed to read public key for {algorithm}"),
                    error,
                )
            })?;
            if public_key.len() != info.public_key_bytes {
                return Err(MajikSignatureError::key(format!(
                    "Public key for {algorithm} must contain exactly {} bytes",
                    info.public_key_bytes
                )));
            }
            keys.push(SignerKeyEntry { id: algorithm.clone(), public_key: bytes_to_base64(&public_key) });
        }
        keys.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(ExpectedSignerV2 { signer_id: key.fingerprint().to_string(), keys })
    }

    /// Sign exact content bytes and return a detached algorithm-tagged V2 record.
    pub fn sign_detached(
        content: &[u8],
        key: &MajikKey,
        options: Option<&SignOptionsV2>,
    ) -> MajikSignatureResult<MajikSignatureRecordV2> {
        MajikSignatureRecordV2::sign(content, key, options)
    }

    /// Verify a detached V2 record against independently supplied trusted keys.
    pub fn verify_detached(
        content: &[u8],
        signature: &MajikSignatureRecordV2,
        expected_signer: &ExpectedSignerV2,
        now: Option<Timestamp>,
    ) -> MajikSignatureResult<VerificationResultV2> {
        signature.verify(content, expected_signer, now)
    }
}
