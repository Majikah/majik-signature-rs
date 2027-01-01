//! Signature-algorithm registry, matching core/signature/algorithms.ts.

use std::collections::BTreeSet;

use super::profiles::SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS;
use crate::core::constants::{
    COMPOSITE_ML_DSA_44_ED25519_PUBLIC_KEY_LEN, COMPOSITE_ML_DSA_44_ED25519_SIGNATURE_LEN,
    COMPOSITE_ML_DSA_65_ECDSA_P256_PUBLIC_KEY_LEN, COMPOSITE_ML_DSA_65_ECDSA_P256_SIGNATURE_MAX_LEN,
    COMPOSITE_ML_DSA_65_ECDSA_P256_SIGNATURE_MIN_LEN, COMPOSITE_ML_DSA_65_ED25519_PUBLIC_KEY_LEN,
    COMPOSITE_ML_DSA_65_ED25519_SIGNATURE_LEN, ED25519_PUBLIC_KEY_LEN, ED25519_SECRET_KEY_LEN,
    ED25519_SIGNATURE_LEN, FALCON_1024_PUBLIC_KEY_LEN, FALCON_1024_SECRET_KEY_LEN, FALCON_1024_SIGNATURE_LEN,
    FALCON_512_PUBLIC_KEY_LEN, FALCON_512_SECRET_KEY_LEN, FALCON_512_SIGNATURE_LEN, MAX_ALGORITHM_ID_CHARS,
    MAX_SIGNATURE_ALGORITHMS_PER_RECORD, ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SECRET_KEY_LEN,
    ML_DSA_44_SIGNATURE_LEN, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SECRET_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
    ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SECRET_KEY_LEN, ML_DSA_87_SIGNATURE_LEN,
    RFC10073_COMPOSITE_PRIVATE_KEY_LEN, SLH_DSA_128F_PUBLIC_KEY_LEN, SLH_DSA_128F_SECRET_KEY_LEN,
    SLH_DSA_128F_SIGNATURE_LEN, SLH_DSA_128S_PUBLIC_KEY_LEN, SLH_DSA_128S_SECRET_KEY_LEN,
    SLH_DSA_128S_SIGNATURE_LEN, SLH_DSA_192F_PUBLIC_KEY_LEN, SLH_DSA_192F_SECRET_KEY_LEN,
    SLH_DSA_192F_SIGNATURE_LEN, SLH_DSA_192S_PUBLIC_KEY_LEN, SLH_DSA_192S_SECRET_KEY_LEN,
    SLH_DSA_192S_SIGNATURE_LEN, SLH_DSA_256F_PUBLIC_KEY_LEN, SLH_DSA_256F_SECRET_KEY_LEN,
    SLH_DSA_256F_SIGNATURE_LEN, SLH_DSA_256S_PUBLIC_KEY_LEN, SLH_DSA_256S_SECRET_KEY_LEN,
    SLH_DSA_256S_SIGNATURE_LEN,
};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};

/// Default V2 signing profile remains the established Ed25519 + ML-DSA-87 hybrid.
pub const DEFAULT_SIGNATURE_ALGORITHMS: [&str; 2] = SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS;

/// Key, signature, and standards metadata for one registered signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureAlgorithmInfo {
    /// Canonical namespaced algorithm identifier used in records and options.
    pub id: &'static str,
    /// Human-readable algorithm name.
    pub name: &'static str,
    /// Standard or specification associated with this algorithm implementation.
    pub standard: &'static str,
    /// Expected encoded public-key length, in bytes.
    pub public_key_bytes: usize,
    /// Expected secret-key length, in bytes.
    pub private_key_bytes: usize,
    /// Encoded signature length, in bytes.
    /// Minimum encoded signature length; equals `signature_bytes` for fixed-size formats.
    pub signature_min_bytes: usize,
    /// Maximum encoded signature length (exact length for fixed-size formats).
    pub signature_bytes: usize,
}

const SIGNATURE_ALGORITHMS: [SignatureAlgorithmInfo; 21] = [
    SignatureAlgorithmInfo {
        id: "classic:ed25519",
        name: "Ed25519",
        standard: "RFC 8032",
        public_key_bytes: ED25519_PUBLIC_KEY_LEN,
        private_key_bytes: ED25519_SECRET_KEY_LEN,
        signature_min_bytes: ED25519_SIGNATURE_LEN,
        signature_bytes: ED25519_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:composite-ml-dsa-44-ed25519",
        name: "ML-DSA-44 + Ed25519",
        standard: "RFC 10073 / RFC 10082",
        public_key_bytes: COMPOSITE_ML_DSA_44_ED25519_PUBLIC_KEY_LEN,
        private_key_bytes: RFC10073_COMPOSITE_PRIVATE_KEY_LEN,
        signature_min_bytes: COMPOSITE_ML_DSA_44_ED25519_SIGNATURE_LEN,
        signature_bytes: COMPOSITE_ML_DSA_44_ED25519_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:composite-ml-dsa-65-ecdsa-p256",
        name: "ML-DSA-65 + ECDSA P-256",
        standard: "RFC 10073 / RFC 10082",
        public_key_bytes: COMPOSITE_ML_DSA_65_ECDSA_P256_PUBLIC_KEY_LEN,
        private_key_bytes: RFC10073_COMPOSITE_PRIVATE_KEY_LEN,
        signature_min_bytes: COMPOSITE_ML_DSA_65_ECDSA_P256_SIGNATURE_MIN_LEN,
        signature_bytes: COMPOSITE_ML_DSA_65_ECDSA_P256_SIGNATURE_MAX_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:composite-ml-dsa-65-ed25519",
        name: "ML-DSA-65 + Ed25519",
        standard: "RFC 10073 / RFC 10082",
        public_key_bytes: COMPOSITE_ML_DSA_65_ED25519_PUBLIC_KEY_LEN,
        private_key_bytes: RFC10073_COMPOSITE_PRIVATE_KEY_LEN,
        signature_min_bytes: COMPOSITE_ML_DSA_65_ED25519_SIGNATURE_LEN,
        signature_bytes: COMPOSITE_ML_DSA_65_ED25519_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:falcon-1024",
        name: "Falcon-1024 (Round 3)",
        standard: "Falcon Round 3 (padded signature encoding)",
        public_key_bytes: FALCON_1024_PUBLIC_KEY_LEN,
        private_key_bytes: FALCON_1024_SECRET_KEY_LEN,
        signature_min_bytes: FALCON_1024_SIGNATURE_LEN,
        signature_bytes: FALCON_1024_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:falcon-512",
        name: "Falcon-512 (Round 3)",
        standard: "Falcon Round 3 (padded signature encoding)",
        public_key_bytes: FALCON_512_PUBLIC_KEY_LEN,
        private_key_bytes: FALCON_512_SECRET_KEY_LEN,
        signature_min_bytes: FALCON_512_SIGNATURE_LEN,
        signature_bytes: FALCON_512_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:ml-dsa-44",
        name: "ML-DSA-44",
        standard: "FIPS 204",
        public_key_bytes: ML_DSA_44_PUBLIC_KEY_LEN,
        private_key_bytes: ML_DSA_44_SECRET_KEY_LEN,
        signature_min_bytes: ML_DSA_44_SIGNATURE_LEN,
        signature_bytes: ML_DSA_44_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:ml-dsa-65",
        name: "ML-DSA-65",
        standard: "FIPS 204",
        public_key_bytes: ML_DSA_65_PUBLIC_KEY_LEN,
        private_key_bytes: ML_DSA_65_SECRET_KEY_LEN,
        signature_min_bytes: ML_DSA_65_SIGNATURE_LEN,
        signature_bytes: ML_DSA_65_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:ml-dsa-87",
        name: "ML-DSA-87",
        standard: "FIPS 204",
        public_key_bytes: ML_DSA_87_PUBLIC_KEY_LEN,
        private_key_bytes: ML_DSA_87_SECRET_KEY_LEN,
        signature_min_bytes: ML_DSA_87_SIGNATURE_LEN,
        signature_bytes: ML_DSA_87_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:slh-dsa-sha2-128f",
        name: "SLH-DSA-SHA2-128f",
        standard: "FIPS 205 (SHA2-128f)",
        public_key_bytes: SLH_DSA_128F_PUBLIC_KEY_LEN,
        private_key_bytes: SLH_DSA_128F_SECRET_KEY_LEN,
        signature_min_bytes: SLH_DSA_128F_SIGNATURE_LEN,
        signature_bytes: SLH_DSA_128F_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:slh-dsa-sha2-128s",
        name: "SLH-DSA-SHA2-128s",
        standard: "FIPS 205 (SHA2-128s)",
        public_key_bytes: SLH_DSA_128S_PUBLIC_KEY_LEN,
        private_key_bytes: SLH_DSA_128S_SECRET_KEY_LEN,
        signature_min_bytes: SLH_DSA_128S_SIGNATURE_LEN,
        signature_bytes: SLH_DSA_128S_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:slh-dsa-sha2-192f",
        name: "SLH-DSA-SHA2-192f",
        standard: "FIPS 205 (SHA2-192f)",
        public_key_bytes: SLH_DSA_192F_PUBLIC_KEY_LEN,
        private_key_bytes: SLH_DSA_192F_SECRET_KEY_LEN,
        signature_min_bytes: SLH_DSA_192F_SIGNATURE_LEN,
        signature_bytes: SLH_DSA_192F_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:slh-dsa-sha2-192s",
        name: "SLH-DSA-SHA2-192s",
        standard: "FIPS 205 (SHA2-192s)",
        public_key_bytes: SLH_DSA_192S_PUBLIC_KEY_LEN,
        private_key_bytes: SLH_DSA_192S_SECRET_KEY_LEN,
        signature_min_bytes: SLH_DSA_192S_SIGNATURE_LEN,
        signature_bytes: SLH_DSA_192S_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:slh-dsa-sha2-256f",
        name: "SLH-DSA-SHA2-256f",
        standard: "FIPS 205 (SHA2-256f)",
        public_key_bytes: SLH_DSA_256F_PUBLIC_KEY_LEN,
        private_key_bytes: SLH_DSA_256F_SECRET_KEY_LEN,
        signature_min_bytes: SLH_DSA_256F_SIGNATURE_LEN,
        signature_bytes: SLH_DSA_256F_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:slh-dsa-sha2-256s",
        name: "SLH-DSA-SHA2-256s",
        standard: "FIPS 205 (SHA2-256s)",
        public_key_bytes: SLH_DSA_256S_PUBLIC_KEY_LEN,
        private_key_bytes: SLH_DSA_256S_SECRET_KEY_LEN,
        signature_min_bytes: SLH_DSA_256S_SIGNATURE_LEN,
        signature_bytes: SLH_DSA_256S_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:slh-dsa-shake-128f",
        name: "SLH-DSA-SHAKE-128f",
        standard: "FIPS 205 (SHAKE-128f)",
        public_key_bytes: SLH_DSA_128F_PUBLIC_KEY_LEN,
        private_key_bytes: SLH_DSA_128F_SECRET_KEY_LEN,
        signature_min_bytes: SLH_DSA_128F_SIGNATURE_LEN,
        signature_bytes: SLH_DSA_128F_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:slh-dsa-shake-128s",
        name: "SLH-DSA-SHAKE-128s",
        standard: "FIPS 205 (SHAKE-128s)",
        public_key_bytes: SLH_DSA_128S_PUBLIC_KEY_LEN,
        private_key_bytes: SLH_DSA_128S_SECRET_KEY_LEN,
        signature_min_bytes: SLH_DSA_128S_SIGNATURE_LEN,
        signature_bytes: SLH_DSA_128S_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:slh-dsa-shake-192f",
        name: "SLH-DSA-SHAKE-192f",
        standard: "FIPS 205 (SHAKE-192f)",
        public_key_bytes: SLH_DSA_192F_PUBLIC_KEY_LEN,
        private_key_bytes: SLH_DSA_192F_SECRET_KEY_LEN,
        signature_min_bytes: SLH_DSA_192F_SIGNATURE_LEN,
        signature_bytes: SLH_DSA_192F_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:slh-dsa-shake-192s",
        name: "SLH-DSA-SHAKE-192s",
        standard: "FIPS 205 (SHAKE-192s)",
        public_key_bytes: SLH_DSA_192S_PUBLIC_KEY_LEN,
        private_key_bytes: SLH_DSA_192S_SECRET_KEY_LEN,
        signature_min_bytes: SLH_DSA_192S_SIGNATURE_LEN,
        signature_bytes: SLH_DSA_192S_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:slh-dsa-shake-256f",
        name: "SLH-DSA-SHAKE-256f",
        standard: "FIPS 205 (SHAKE-256f)",
        public_key_bytes: SLH_DSA_256F_PUBLIC_KEY_LEN,
        private_key_bytes: SLH_DSA_256F_SECRET_KEY_LEN,
        signature_min_bytes: SLH_DSA_256F_SIGNATURE_LEN,
        signature_bytes: SLH_DSA_256F_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:slh-dsa-shake-256s",
        name: "SLH-DSA-SHAKE-256s",
        standard: "FIPS 205 (SHAKE-256s)",
        public_key_bytes: SLH_DSA_256S_PUBLIC_KEY_LEN,
        private_key_bytes: SLH_DSA_256S_SECRET_KEY_LEN,
        signature_min_bytes: SLH_DSA_256S_SIGNATURE_LEN,
        signature_bytes: SLH_DSA_256S_SIGNATURE_LEN,
    },
];

/// Immutable registry of concrete signature primitives supported by this Rust build.
pub struct SignatureHandlerRegistry;

impl SignatureHandlerRegistry {
    /// Return metadata for every signature handler registered in this build.
    pub fn list() -> &'static [SignatureAlgorithmInfo] {
        &SIGNATURE_ALGORITHMS
    }

    /// Look up a registered signature algorithm by its canonical identifier.
    pub fn get(id: &str) -> Option<&'static SignatureAlgorithmInfo> {
        SIGNATURE_ALGORITHMS.iter().find(|entry| entry.id == id)
    }

    /// Look up a registered algorithm or return a validation error.
    ///
    /// # Errors
    /// Returns an error when `id` is not registered in this build.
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
