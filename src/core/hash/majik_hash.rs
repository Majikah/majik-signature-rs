//! Immutable, algorithm-agile digest value object, matching core/hash/majik-hash.ts.

use serde::{Deserialize, Serialize};

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::handler::{HashHandlerRegistry, IncrementalHasher};
use crate::core::hash::legacy::bytes_to_base64;
use crate::core::hash::registry::{HashAlgorithmId, HashAlgorithmInfo};
use crate::core::hash::validator::HashValidator;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
/// JSON hash model whose digest is represented as lowercase hexadecimal.
pub struct MajikHashJSON {
    /// Canonical algorithm identifier for the digest.
    pub alg: String,
    /// Lowercase hexadecimal digest representation.
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
/// Legacy JSON hash model whose digest is represented as Base64.
pub struct MajikHashBase64JSON {
    /// Canonical algorithm identifier for the digest.
    pub alg: String,
    /// Base64-encoded digest bytes.
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// CBOR hash model that stores digest bytes natively.
pub struct MajikHashCBOR {
    /// Canonical algorithm identifier for the digest.
    pub alg: String,
    /// Raw digest bytes encoded as a CBOR byte string.
    pub hash: Vec<u8>,
}

/// Compatibility alias for the canonical JSON hash model.
pub type HashEntry = MajikHashJSON;

#[derive(Debug, Clone, PartialEq, Eq)]
/// Validated, algorithm-tagged digest value. The internal representation is raw bytes.
pub struct MajikHash {
    alg: HashAlgorithmId,
    bytes: Vec<u8>,
}

/// Incremental hash writer for hashing content in bounded-memory chunks.
pub struct MajikHashWriter {
    alg: HashAlgorithmId,
    state: Option<Box<dyn IncrementalHasher>>,
}

impl MajikHash {
    fn new(alg: HashAlgorithmId, bytes: Vec<u8>) -> MajikSignatureResult<Self> {
        HashValidator::validate_bytes(&bytes, alg)?;
        Ok(Self { alg, bytes })
    }

    /// Return metadata for the registered hash algorithms.
    pub fn algorithms() -> &'static [HashAlgorithmInfo] {
        HashHandlerRegistry::list()
    }

    /// Return the typed algorithm identifier for this digest.
    pub fn alg(&self) -> HashAlgorithmId {
        self.alg
    }

    /// Return the canonical human-readable algorithm name.
    pub fn algorithm(&self) -> &'static str {
        self.alg.name()
    }

    /// Return the length of this digest in bytes.
    pub fn byte_length(&self) -> usize {
        self.bytes.len()
    }

    /// Return a copy of the raw digest bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Encode the digest as lowercase hexadecimal.
    pub fn to_hex(&self) -> String {
        hex::encode(&self.bytes)
    }

    /// Encode the digest bytes using standard Base64.
    pub fn to_base64(&self) -> String {
        bytes_to_base64(&self.bytes)
    }

    /// Return the canonical JSON hash model (lowercase hexadecimal).
    pub fn to_json(&self) -> MajikHashJSON {
        self.to_json_hex()
    }

    /// Return the canonical JSON model with a lowercase hexadecimal digest.
    pub fn to_json_hex(&self) -> MajikHashJSON {
        MajikHashJSON { alg: self.alg.as_str().to_string(), hash: self.to_hex() }
    }

    /// Return the legacy Base64 JSON hash model.
    pub fn to_json_base64(&self) -> MajikHashBase64JSON {
        MajikHashBase64JSON { alg: self.alg.as_str().to_string(), hash: self.to_base64() }
    }

    /// Return a CBOR-ready model containing raw digest bytes.
    pub fn to_cbor(&self) -> MajikHashCBOR {
        MajikHashCBOR { alg: self.alg.as_str().to_string(), hash: self.to_bytes() }
    }

    /// Compare both algorithm identifiers and digest bytes using a constant-time byte comparison.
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

    /// Compute a one-shot digest of `input` using `alg`.
    ///
    /// # Errors
    /// Returns an error when the digest encoding or length is invalid, or when the writer has already been finalized.
    pub fn digest(input: &[u8], alg: HashAlgorithmId) -> Self {
        let bytes = HashHandlerRegistry::require(alg).digest(input);
        Self::new(alg, bytes).expect("registered hash handler returns its defined digest length")
    }

    /// Create an incremental writer for the selected algorithm.
    pub fn create_writer(alg: HashAlgorithmId) -> MajikHashWriter {
        MajikHashWriter::new(alg)
    }

    /// Construct a digest from raw bytes and validate the algorithm-specific digest length.
    ///
    /// # Errors
    /// Returns an error when the digest encoding or length is invalid, or when the writer has already been finalized.
    pub fn from_bytes(bytes: &[u8], alg: HashAlgorithmId) -> MajikSignatureResult<Self> {
        Self::new(alg, bytes.to_vec())
    }

    /// Decode a hexadecimal digest and validate its algorithm-specific length.
    ///
    /// # Errors
    /// Returns an error when the digest encoding or length is invalid, or when the writer has already been finalized.
    pub fn from_hex(value: &str, alg: HashAlgorithmId) -> MajikSignatureResult<Self> {
        let parsed = HashValidator::parse_hex(value, alg, false)?;
        Self::new(parsed.alg, parsed.bytes)
    }

    /// Parse and validate the canonical JSON hash representation.
    ///
    /// # Errors
    /// Returns an error when the digest encoding or length is invalid, or when the writer has already been finalized.
    pub fn from_json(input: &MajikHashJSON) -> MajikSignatureResult<Self> {
        HashValidator::parse_json(input)
    }

    /// Parse and validate the CBOR hash representation.
    ///
    /// # Errors
    /// Returns an error when the digest encoding or length is invalid, or when the writer has already been finalized.
    pub fn from_cbor(input: &MajikHashCBOR) -> MajikSignatureResult<Self> {
        let parsed = HashValidator::parse_cbor(input)?;
        Self::new(parsed.alg, parsed.bytes)
    }

    /// Decode a Base64 digest and validate its algorithm-specific length.
    ///
    /// # Errors
    /// Returns an error when the digest encoding or length is invalid, or when the writer has already been finalized.
    pub fn from_base64(value: &str, alg: HashAlgorithmId) -> MajikSignatureResult<Self> {
        let parsed = HashValidator::parse_base64(value, alg)?;
        Self::new(parsed.alg, parsed.bytes)
    }

    /// Parse the legacy Base64 digest representation.
    ///
    /// # Errors
    /// Returns an error when the digest encoding or length is invalid, or when the writer has already been finalized.
    pub fn from_legacy_base64(value: &str, alg: HashAlgorithmId) -> MajikSignatureResult<Self> {
        Self::from_base64(value, alg)
    }

    /// Parse the legacy hexadecimal digest representation, accepting an optional `0x` prefix.
    ///
    /// # Errors
    /// Returns an error when the digest encoding or length is invalid, or when the writer has already been finalized.
    pub fn from_legacy_hex(value: &str, alg: HashAlgorithmId) -> MajikSignatureResult<Self> {
        let normalized = value.strip_prefix("0x").unwrap_or(value);
        let parsed = HashValidator::parse_hex(normalized, alg, false)?;
        Self::new(parsed.alg, parsed.bytes)
    }
}

impl MajikHashWriter {
    /// Create an incremental digest writer for `alg`.
    pub fn new(alg: HashAlgorithmId) -> Self {
        Self { alg, state: Some(HashHandlerRegistry::require(alg).create()) }
    }

    /// Append the next content chunk to the running digest.
    ///
    /// # Errors
    /// Returns an error when the digest encoding or length is invalid, or when the writer has already been finalized.
    pub fn update(&mut self, chunk: &[u8]) -> MajikSignatureResult<()> {
        let state = self
            .state
            .as_mut()
            .ok_or_else(|| MajikSignatureError::new("MajikHash writer is already finalized"))?;
        if !chunk.is_empty() {
            state.update(chunk);
        }
        Ok(())
    }

    /// Finalize the writer and return the computed digest.
    ///
    /// # Errors
    /// Returns an error when the digest encoding or length is invalid, or when the writer has already been finalized.
    pub fn digest(&mut self) -> MajikSignatureResult<MajikHash> {
        let state = self
            .state
            .take()
            .ok_or_else(|| MajikSignatureError::new("MajikHash writer is already finalized"))?;
        MajikHash::new(self.alg, state.digest())
    }

    /// Finalize the writer and return the computed digest.
    ///
    /// # Errors
    /// Returns an error when the digest encoding or length is invalid, or when the writer has already been finalized.
    pub fn finalize(&mut self) -> MajikSignatureResult<MajikHash> {
        self.digest()
    }
}
