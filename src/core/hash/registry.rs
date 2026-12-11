//! Registered digest identifiers and metadata, matching core/hash/registry.ts.

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};

/// Identifiers for the hash algorithms registered by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum HashAlgorithmId {
    /// SHA-256 (32-byte digest).
    #[default]
    Sha256,
    /// SHA-384 (48-byte digest).
    Sha384,
    /// SHA-512 (64-byte digest).
    Sha512,
    /// SHA3-256 (32-byte digest).
    Sha3_256,
    /// SHA3-512 (64-byte digest).
    Sha3_512,
}

impl HashAlgorithmId {
    /// Return the canonical namespaced identifier used in protocol records.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "hash:sha-256",
            Self::Sha384 => "hash:sha-384",
            Self::Sha512 => "hash:sha-512",
            Self::Sha3_256 => "hash:sha3-256",
            Self::Sha3_512 => "hash:sha3-512",
        }
    }

    /// Return the human-readable name of this hash algorithm.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
            Self::Sha3_256 => "SHA3-256",
            Self::Sha3_512 => "SHA3-512",
        }
    }

    /// Return the fixed output length for this algorithm, in bytes.
    pub const fn digest_length_bytes(self) -> usize {
        match self {
            Self::Sha256 | Self::Sha3_256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 | Self::Sha3_512 => 64,
        }
    }

    /// Parse a canonical namespaced hash-algorithm identifier.
    ///
    /// # Errors
    /// Returns a validation error when `value` is not registered.
    pub fn parse(value: &str) -> MajikSignatureResult<Self> {
        match value {
            "hash:sha-256" => Ok(Self::Sha256),
            "hash:sha-384" => Ok(Self::Sha384),
            "hash:sha-512" => Ok(Self::Sha512),
            "hash:sha3-256" => Ok(Self::Sha3_256),
            "hash:sha3-512" => Ok(Self::Sha3_512),
            _ => Err(MajikSignatureError::validation(
                format!("Unsupported hash algorithm: {value}"),
                Some("alg"),
            )),
        }
    }
}

/// Metadata for one registered hash algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashAlgorithmInfo {
    /// Typed identifier used to select the implementation.
    pub id: HashAlgorithmId,
    /// Human-readable algorithm name.
    pub name: &'static str,
    /// Fixed digest output length, in bytes.
    pub digest_length_bytes: usize,
}

/// Metadata for every hash algorithm currently registered by the crate.
pub const HASH_ALGORITHMS: [HashAlgorithmInfo; 5] = [
    HashAlgorithmInfo { id: HashAlgorithmId::Sha256, name: "SHA-256", digest_length_bytes: 32 },
    HashAlgorithmInfo { id: HashAlgorithmId::Sha384, name: "SHA-384", digest_length_bytes: 48 },
    HashAlgorithmInfo { id: HashAlgorithmId::Sha512, name: "SHA-512", digest_length_bytes: 64 },
    HashAlgorithmInfo { id: HashAlgorithmId::Sha3_256, name: "SHA3-256", digest_length_bytes: 32 },
    HashAlgorithmInfo { id: HashAlgorithmId::Sha3_512, name: "SHA3-512", digest_length_bytes: 64 },
];
