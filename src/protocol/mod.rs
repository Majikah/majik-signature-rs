//! Explicit versioned protocol surfaces.
//!
//! V1 remains available for legacy signatures. V2 has separate models and
//! canonical signing rules. Version detection is structural only; callers
//! must still perform cryptographic verification with trusted keys.

pub mod v1;
pub mod v2;

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};

/// Protocol generation identified by an artifact's explicit version field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureProtocolVersion {
    V1,
    V2,
}

/// Resolve an explicit version field. Missing, malformed, and future versions
/// are rejected; this function never guesses a protocol from field lengths.
pub fn detect_signature_version(
    version: Option<u64>,
) -> MajikSignatureResult<SignatureProtocolVersion> {
    match version {
        Some(1) => Ok(SignatureProtocolVersion::V1),
        Some(2) => Ok(SignatureProtocolVersion::V2),
        Some(other) => Err(MajikSignatureError::validation(
            format!("Unsupported signature protocol version: {other}"),
            Some("version"),
        )),
        None => Err(MajikSignatureError::validation(
            "Signature protocol version is required",
            Some("version"),
        )),
    }
}
