//! Algorithm-agile hash primitives for the version-2 Majik Signature protocol.
//!
//! V1 hash fields are frozen Base64 strings. V2 hash values carry a namespaced
//! algorithm identifier and canonical lowercase hexadecimal JSON representation.
//! CBOR/container adapters should encode the raw bytes as CBOR byte strings.

use sha2::{Digest, Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_512};

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};

/// Namespaced hash identifiers used by the V2 wire contract.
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
    /// Stable wire identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "hash:sha-256",
            Self::Sha384 => "hash:sha-384",
            Self::Sha512 => "hash:sha-512",
            Self::Sha3_256 => "hash:sha3-256",
            Self::Sha3_512 => "hash:sha3-512",
        }
    }

    /// Human-readable algorithm name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
            Self::Sha3_256 => "SHA3-256",
            Self::Sha3_512 => "SHA3-512",
        }
    }

    /// Required digest length.
    pub const fn digest_length_bytes(self) -> usize {
        match self {
            Self::Sha256 | Self::Sha3_256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 | Self::Sha3_512 => 64,
        }
    }

    /// Resolve a stable namespaced identifier. Unknown IDs fail closed.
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

/// Public metadata for a hash algorithm registered in this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashAlgorithmInfo {
    pub id: HashAlgorithmId,
    pub name: &'static str,
    pub digest_length_bytes: usize,
}

/// Immutable registry of hash algorithms implemented by this Rust crate.
pub static HASH_ALGORITHMS: [HashAlgorithmInfo; 5] = [
    HashAlgorithmInfo { id: HashAlgorithmId::Sha256, name: "SHA-256", digest_length_bytes: 32 },
    HashAlgorithmInfo { id: HashAlgorithmId::Sha384, name: "SHA-384", digest_length_bytes: 48 },
    HashAlgorithmInfo { id: HashAlgorithmId::Sha512, name: "SHA-512", digest_length_bytes: 64 },
    HashAlgorithmInfo { id: HashAlgorithmId::Sha3_256, name: "SHA3-256", digest_length_bytes: 32 },
    HashAlgorithmInfo { id: HashAlgorithmId::Sha3_512, name: "SHA3-512", digest_length_bytes: 64 },
];

/// Canonical V2 JSON form. The hash field is lowercase hexadecimal.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikHashJSON {
    pub alg: String,
    pub hash: String,
}

/// CBOR adapter input/output. Container encoders must write hash as a byte string,
/// not as a CBOR array or hexadecimal text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikHashCBOR {
    pub alg: String,
    pub hash: Vec<u8>,
}

/// Immutable digest value. Internal storage is always raw digest bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikHash {
    alg: HashAlgorithmId,
    bytes: Vec<u8>,
}

enum HashState {
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
    Sha3_256(Sha3_256),
    Sha3_512(Sha3_512),
}

/// Incremental writer for hashing large inputs without buffering the complete content.
pub struct MajikHashWriter {
    alg: HashAlgorithmId,
    state: Option<HashState>,
}

impl HashState {
    fn new(alg: HashAlgorithmId) -> Self {
        match alg {
            HashAlgorithmId::Sha256 => Self::Sha256(Sha256::new()),
            HashAlgorithmId::Sha384 => Self::Sha384(Sha384::new()),
            HashAlgorithmId::Sha512 => Self::Sha512(Sha512::new()),
            HashAlgorithmId::Sha3_256 => Self::Sha3_256(Sha3_256::new()),
            HashAlgorithmId::Sha3_512 => Self::Sha3_512(Sha3_512::new()),
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha256(state) => state.update(bytes),
            Self::Sha384(state) => state.update(bytes),
            Self::Sha512(state) => state.update(bytes),
            Self::Sha3_256(state) => state.update(bytes),
            Self::Sha3_512(state) => state.update(bytes),
        }
    }

    fn finalize(self) -> Vec<u8> {
        match self {
            Self::Sha256(state) => state.finalize().to_vec(),
            Self::Sha384(state) => state.finalize().to_vec(),
            Self::Sha512(state) => state.finalize().to_vec(),
            Self::Sha3_256(state) => state.finalize().to_vec(),
            Self::Sha3_512(state) => state.finalize().to_vec(),
        }
    }
}

impl MajikHash {
    fn new(alg: HashAlgorithmId, bytes: Vec<u8>) -> MajikSignatureResult<Self> {
        if bytes.len() != alg.digest_length_bytes() {
            return Err(MajikSignatureError::validation(
                format!(
                    "Digest for {} must be exactly {} bytes; received {}",
                    alg.as_str(),
                    alg.digest_length_bytes(),
                    bytes.len()
                ),
                Some("hash"),
            ));
        }
        Ok(Self { alg, bytes })
    }

    /// All hash algorithms implemented by this crate, in stable registry order.
    pub fn algorithms() -> &'static [HashAlgorithmInfo] {
        &HASH_ALGORITHMS
    }

    /// Algorithm identifier.
    pub fn alg(&self) -> HashAlgorithmId {
        self.alg
    }

    /// Human-readable algorithm name.
    pub fn algorithm(&self) -> &'static str {
        self.alg.name()
    }

    /// Digest length in bytes.
    pub fn byte_length(&self) -> usize {
        self.bytes.len()
    }

    /// Return a copy of the raw digest bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Canonical lowercase hexadecimal digest without a prefix.
    pub fn to_hex(&self) -> String {
        hex::encode(&self.bytes)
    }

    /// Explicit Base64 compatibility representation.
    pub fn to_base64(&self) -> String {
        crate::core::hash::bytes_to_base64(&self.bytes)
    }

    /// Canonical V2 JSON representation.
    pub fn to_json(&self) -> MajikHashJSON {
        MajikHashJSON {
            alg: self.alg.as_str().to_string(),
            hash: self.to_hex(),
        }
    }

    /// CBOR adapter representation. Encoders must preserve the byte-string type.
    pub fn to_cbor(&self) -> MajikHashCBOR {
        MajikHashCBOR {
            alg: self.alg.as_str().to_string(),
            hash: self.to_bytes(),
        }
    }

    /// Compare both algorithm identity and digest bytes.
    pub fn equals(&self, other: &Self) -> bool {
        if self.alg != other.alg || self.bytes.len() != other.bytes.len() {
            return false;
        }
        let mut difference = 0u8;
        for (left, right) in self.bytes.iter().zip(other.bytes.iter()) {
            difference |= left ^ right;
        }
        difference == 0
    }

    /// Hash bytes using a registered algorithm. SHA-256 is the default.
    pub fn digest(input: &[u8], alg: HashAlgorithmId) -> Self {
        let mut writer = MajikHashWriter::new(alg);
        writer.update(input);
        writer.finalize().expect("registered hash output has a fixed length")
    }

    /// Create an incremental writer for the selected algorithm.
    pub fn create_writer(alg: HashAlgorithmId) -> MajikHashWriter {
        MajikHashWriter::new(alg)
    }

    /// Construct from raw digest bytes, enforcing the registered output length.
    pub fn from_bytes(bytes: &[u8], alg: HashAlgorithmId) -> MajikSignatureResult<Self> {
        Self::new(alg, bytes.to_vec())
    }

    /// Construct from a lowercase hexadecimal digest.
    pub fn from_hex(value: &str, alg: HashAlgorithmId) -> MajikSignatureResult<Self> {
        if value.len() != alg.digest_length_bytes() * 2
            || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
            || value.bytes().any(|byte| byte.is_ascii_uppercase())
        {
            return Err(MajikSignatureError::validation(
                format!(
                    "hash must be exactly {} lowercase hexadecimal characters",
                    alg.digest_length_bytes() * 2
                ),
                Some("hash"),
            ));
        }
        let bytes = hex::decode(value).map_err(|error| {
            MajikSignatureError::with_cause("Invalid hexadecimal digest", error)
        })?;
        Self::new(alg, bytes)
    }

    /// Strictly parse a V2 JSON hash entry.
    pub fn from_json(input: &MajikHashJSON) -> MajikSignatureResult<Self> {
        let alg = HashAlgorithmId::parse(&input.alg)?;
        Self::from_hex(&input.hash, alg)
    }

    /// Parse the native-byte-string CBOR adapter representation.
    pub fn from_cbor(input: &MajikHashCBOR) -> MajikSignatureResult<Self> {
        let alg = HashAlgorithmId::parse(&input.alg)?;
        Self::from_bytes(&input.hash, alg)
    }

    /// Explicit compatibility parser for legacy Base64 digest fields.
    pub fn from_legacy_base64(value: &str, alg: HashAlgorithmId) -> MajikSignatureResult<Self> {
        let bytes = crate::core::hash::base64_to_bytes(value)?;
        if crate::core::hash::bytes_to_base64(&bytes) != value {
            return Err(MajikSignatureError::validation(
                "Legacy Base64 digest must use canonical padded Base64",
                Some("hash"),
            ));
        }
        Self::new(alg, bytes)
    }

    /// Explicit compatibility parser for legacy hexadecimal digest fields.
    pub fn from_legacy_hex(value: &str, alg: HashAlgorithmId) -> MajikSignatureResult<Self> {
        let normalized = value.strip_prefix("0x").unwrap_or(value);
        let bytes = hex::decode(normalized).map_err(|error| {
            MajikSignatureError::with_cause("Invalid legacy hexadecimal digest", error)
        })?;
        Self::new(alg, bytes)
    }
}

impl MajikHashWriter {
    pub fn new(alg: HashAlgorithmId) -> Self {
        Self {
            alg,
            state: Some(HashState::new(alg)),
        }
    }

    /// Add bytes in their original order.
    pub fn update(&mut self, chunk: &[u8]) -> MajikSignatureResult<()> {
        let state = self.state.as_mut().ok_or_else(|| {
            MajikSignatureError::new("MajikHash writer has already been finalized")
        })?;
        state.update(chunk);
        Ok(())
    }

    /// Finalize the digest exactly once.
    pub fn finalize(&mut self) -> MajikSignatureResult<MajikHash> {
        let state = self.state.take().ok_or_else(|| {
            MajikSignatureError::new("MajikHash writer has already been finalized")
        })?;
        MajikHash::new(self.alg, state.finalize())
    }
}

/// Strict structural validation for V2 hash values.
pub struct HashValidator;

impl HashValidator {
    /// Validate a raw digest length for its declared algorithm.
    pub fn validate_bytes(bytes: &[u8], alg: HashAlgorithmId) -> MajikSignatureResult<()> {
        if bytes.len() != alg.digest_length_bytes() {
            return Err(MajikSignatureError::validation(
                format!(
                    "hash for {} must be exactly {} bytes",
                    alg.as_str(),
                    alg.digest_length_bytes()
                ),
                Some("hash"),
            ));
        }
        Ok(())
    }

    /// Validate and parse a canonical V2 JSON hash.
    pub fn parse_json(input: &MajikHashJSON) -> MajikSignatureResult<MajikHash> {
        MajikHash::from_json(input)
    }
}
