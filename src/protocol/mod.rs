//! Explicit versioned protocol surfaces and shared operation contracts.
//!
//! V1 and V2 remain available through explicit compatibility surfaces.
//! V3 is the default for new signing operations. Version detection is
//! structural only; callers must still verify using caller-trusted keys.

pub mod envelope_handler;
pub mod protocol_handler;
pub mod v1;
pub mod v2;
/// Version-3 protocol contracts and runtime.
pub mod v3;

pub use envelope_handler::EnvelopeHandler;
pub use protocol_handler::{
    ProtocolExpectedSignerInput, ProtocolFileDetachedSignInput, ProtocolFileDetachedVerifyInput,
    ProtocolFileHandler, ProtocolFileInput, ProtocolFileSignInput, ProtocolFileVerifyInput, ProtocolHandler,
    ProtocolPublicKeysInput, ProtocolSealFileInput, ProtocolSealFileOptionsV1, ProtocolSealFileOptionsV2,
    ProtocolSignInput, ProtocolSignSessionFileInput, ProtocolSignStreamInput, ProtocolSignTsaInput,
    ProtocolSignTsaOptionsV1, ProtocolVerifyInput, ProtocolVerifySessionFileInput, ProtocolVerifyStreamInput,
    ProtocolVersion,
};
pub type SignatureProtocolVersion = ProtocolVersion;

/// Resolve an explicit version field. Missing, malformed, and future versions
/// are rejected; this function never guesses a protocol from field lengths.
pub fn detect_signature_version(
    version: Option<u64>,
) -> crate::core::errors::MajikSignatureResult<SignatureProtocolVersion> {
    match version {
        Some(1) => Ok(SignatureProtocolVersion::V1),
        Some(2) => Ok(SignatureProtocolVersion::V2),
        Some(3) => Ok(SignatureProtocolVersion::V3),
        Some(other) => Err(crate::core::errors::MajikSignatureError::validation(
            format!("Unsupported signature protocol version: {other}"),
            Some("version"),
        )),
        None => Err(crate::core::errors::MajikSignatureError::validation(
            "Signature protocol version is required",
            Some("version"),
        )),
    }
}
