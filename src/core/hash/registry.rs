//! Registered digest identifiers and metadata, matching core/hash/registry.ts.

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum HashAlgorithmId {
    #[default]
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Sha3_512,
}

impl HashAlgorithmId {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "hash:sha-256",
            Self::Sha384 => "hash:sha-384",
            Self::Sha512 => "hash:sha-512",
            Self::Sha3_256 => "hash:sha3-256",
            Self::Sha3_512 => "hash:sha3-512",
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
            Self::Sha3_256 => "SHA3-256",
            Self::Sha3_512 => "SHA3-512",
        }
    }

    pub const fn digest_length_bytes(self) -> usize {
        match self {
            Self::Sha256 | Self::Sha3_256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 | Self::Sha3_512 => 64,
        }
    }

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashAlgorithmInfo {
    pub id: HashAlgorithmId,
    pub name: &'static str,
    pub digest_length_bytes: usize,
}

pub const HASH_ALGORITHMS: [HashAlgorithmInfo; 5] = [
    HashAlgorithmInfo { id: HashAlgorithmId::Sha256, name: "SHA-256", digest_length_bytes: 32 },
    HashAlgorithmInfo { id: HashAlgorithmId::Sha384, name: "SHA-384", digest_length_bytes: 48 },
    HashAlgorithmInfo { id: HashAlgorithmId::Sha512, name: "SHA-512", digest_length_bytes: 64 },
    HashAlgorithmInfo { id: HashAlgorithmId::Sha3_256, name: "SHA3-256", digest_length_bytes: 32 },
    HashAlgorithmInfo { id: HashAlgorithmId::Sha3_512, name: "SHA3-512", digest_length_bytes: 64 },
];
