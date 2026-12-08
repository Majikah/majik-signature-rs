//! Compatibility helpers for existing Majik Signature callers, matching core/hash/legacy.ts.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use sha2::{Digest, Sha256};

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};

pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    Sha256::digest(input).into()
}

pub fn hash_content(content: &[u8]) -> [u8; 32] {
    sha256_bytes(content)
}

pub fn bytes_to_base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn base64_to_bytes(value: &str) -> MajikSignatureResult<Vec<u8>> {
    STANDARD
        .decode(value)
        .map_err(|error| MajikSignatureError::with_cause("Invalid base64", error))
}
