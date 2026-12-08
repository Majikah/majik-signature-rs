//! Signature-algorithm registry, matching core/signature/algorithms.ts.

use std::collections::BTreeSet;

use crate::core::constants::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SECRET_KEY_LEN, ED25519_SIGNATURE_LEN,
    MAX_ALGORITHM_ID_CHARS, MAX_SIGNATURE_ALGORITHMS_PER_RECORD,
    ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SECRET_KEY_LEN, ML_DSA_87_SIGNATURE_LEN,
};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};

pub const DEFAULT_SIGNATURE_ALGORITHMS: [&str; 2] = ["classic:ed25519", "pq:ml-dsa-87"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureAlgorithmInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub standard: &'static str,
    pub public_key_bytes: usize,
    pub private_key_bytes: usize,
    pub signature_bytes: usize,
}

const SIGNATURE_ALGORITHMS: [SignatureAlgorithmInfo; 2] = [
    SignatureAlgorithmInfo {
        id: "classic:ed25519",
        name: "Ed25519",
        standard: "RFC 8032",
        public_key_bytes: ED25519_PUBLIC_KEY_LEN,
        private_key_bytes: ED25519_SECRET_KEY_LEN,
        signature_bytes: ED25519_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:ml-dsa-87",
        name: "ML-DSA-87",
        standard: "FIPS 204",
        public_key_bytes: ML_DSA_87_PUBLIC_KEY_LEN,
        private_key_bytes: ML_DSA_87_SECRET_KEY_LEN,
        signature_bytes: ML_DSA_87_SIGNATURE_LEN,
    },
];

/// Immutable registry of concrete signature primitives supported by this Rust build.
pub struct SignatureHandlerRegistry;

impl SignatureHandlerRegistry {
    pub fn list() -> &'static [SignatureAlgorithmInfo] {
        &SIGNATURE_ALGORITHMS
    }

    pub fn get(id: &str) -> Option<&'static SignatureAlgorithmInfo> {
        SIGNATURE_ALGORITHMS.iter().find(|entry| entry.id == id)
    }

    pub fn require(id: &str) -> MajikSignatureResult<&'static SignatureAlgorithmInfo> {
        Self::get(id).ok_or_else(|| {
            MajikSignatureError::validation(
                format!("No SignatureHandler is registered for {id}"),
                Some("alg"),
            )
        })
    }

    /// Resolve a non-empty, duplicate-free selection and return it in code-point order.
    pub fn resolve(ids: &[String]) -> MajikSignatureResult<Vec<String>> {
        if ids.is_empty() {
            return Err(MajikSignatureError::validation(
                "At least one signature algorithm must be selected",
                Some("algorithms"),
            ));
        }
        if ids.len() > MAX_SIGNATURE_ALGORITHMS_PER_RECORD {
            return Err(MajikSignatureError::validation(
                format!(
                    "At most {} signature algorithms may be selected",
                    MAX_SIGNATURE_ALGORITHMS_PER_RECORD
                ),
                Some("algorithms"),
            ));
        }

        let mut unique = BTreeSet::new();
        for id in ids {
            if id.is_empty() || id.len() > MAX_ALGORITHM_ID_CHARS || !unique.insert(id.as_str()) {
                return Err(MajikSignatureError::validation(
                    format!("Signature algorithm IDs must be unique bounded strings: {id}"),
                    Some("algorithms"),
                ));
            }
            if Self::get(id).is_none() {
                return Err(MajikSignatureError::validation(
                    format!("No SignatureHandler is registered for {id}"),
                    Some("algorithms"),
                ));
            }
        }
        Ok(unique.into_iter().map(str::to_string).collect())
    }
}
