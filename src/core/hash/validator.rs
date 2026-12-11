//! Structural validation for registered hash algorithms, matching core/hash/validator.ts.

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::legacy::{base64_to_bytes, bytes_to_base64};
use crate::core::hash::majik_hash::{MajikHash, MajikHashCBOR, MajikHashJSON};
use crate::core::hash::registry::HashAlgorithmId;

type R<T> = MajikSignatureResult<T>;

#[derive(Debug, Clone, PartialEq, Eq)]
/// Successfully decoded digest bytes paired with their validated algorithm identifier.
pub struct ParsedHashDigest {
    /// Typed digest algorithm identifier.
    pub alg: HashAlgorithmId,
    /// Raw digest bytes.
    pub bytes: Vec<u8>,
}

/// Structural parser and validator for registered digest formats.
pub struct HashValidator;

impl HashValidator {
    /// Resolve a string algorithm identifier to a registered typed identifier.
    pub fn get_handler(algorithm: &str) -> R<HashAlgorithmId> {
        HashAlgorithmId::parse(algorithm)
    }

    /// Validate that raw digest bytes have the fixed length required by `algorithm`.
    ///
    /// # Errors
    /// Returns a validation error when the digest length is incorrect.
    pub fn validate_bytes(bytes: &[u8], algorithm: HashAlgorithmId) -> R<()> {
        let expected = algorithm.digest_length_bytes();
        if bytes.len() != expected {
            return Err(MajikSignatureError::validation(
                format!("hash for {} must be exactly {expected} bytes", algorithm.as_str()),
                Some("hash"),
            ));
        }
        Ok(())
    }

    /// Decode a hexadecimal digest and validate its exact length and casing policy.
    ///
    /// # Errors
    /// Returns a validation error for malformed, non-canonical, or incorrectly sized input.
    pub fn parse_hex(
        value: &str,
        algorithm: HashAlgorithmId,
        canonical_lowercase: bool,
    ) -> R<ParsedHashDigest> {
        let expected_chars = algorithm.digest_length_bytes() * 2;
        let is_hex = value.bytes().all(|byte| byte.is_ascii_hexdigit());
        if value.len() != expected_chars
            || value.is_empty()
            || !is_hex
            || (canonical_lowercase && value.bytes().any(|byte| byte.is_ascii_uppercase()))
        {
            return Err(MajikSignatureError::validation(
                format!("hash must be exactly {expected_chars} hexadecimal characters"),
                Some("hash"),
            ));
        }
        let bytes = hex::decode(value)
            .map_err(|error| MajikSignatureError::with_cause("Invalid hexadecimal digest", error))?;
        Self::validate_bytes(&bytes, algorithm)?;
        Ok(ParsedHashDigest { alg: algorithm, bytes })
    }

    /// Parse the canonical lowercase-hex JSON digest model into raw bytes.
    pub fn parse_json_digest(input: &MajikHashJSON) -> R<ParsedHashDigest> {
        let algorithm = Self::get_handler(&input.alg)?;
        Self::parse_hex(&input.hash, algorithm, true)
    }

    /// Parse a canonical JSON digest into an immutable MajikHash value.
    pub fn parse_json(input: &MajikHashJSON) -> R<MajikHash> {
        let parsed = Self::parse_json_digest(input)?;
        crate::core::hash::MajikHash::from_bytes(&parsed.bytes, parsed.alg)
    }

    /// Parse a CBOR digest model containing raw digest bytes.
    pub fn parse_cbor(input: &MajikHashCBOR) -> R<ParsedHashDigest> {
        let algorithm = Self::get_handler(&input.alg)?;
        Self::validate_bytes(&input.hash, algorithm)?;
        Ok(ParsedHashDigest { alg: algorithm, bytes: input.hash.clone() })
    }

    /// Decode and validate a canonical Base64 digest for the selected algorithm.
    pub fn parse_base64(value: &str, algorithm: HashAlgorithmId) -> R<ParsedHashDigest> {
        let expected_bytes = algorithm.digest_length_bytes();
        let expected_chars = expected_bytes.div_ceil(3) * 4;
        if value.len() != expected_chars {
            return Err(MajikSignatureError::validation(
                format!("hash must be canonical Base64 for exactly {expected_bytes} bytes"),
                Some("hash"),
            ));
        }
        let bytes = base64_to_bytes(value)?;
        if bytes.len() != expected_bytes || bytes_to_base64(&bytes) != value {
            return Err(MajikSignatureError::validation(
                format!("hash must be canonical Base64 for exactly {expected_bytes} bytes"),
                Some("hash"),
            ));
        }
        Ok(ParsedHashDigest { alg: algorithm, bytes })
    }
}
