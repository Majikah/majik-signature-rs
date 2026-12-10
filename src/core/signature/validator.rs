//! Structural and cryptographic validation for registered signature algorithms,
//! matching core/signature/validator.ts.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};

use super::algorithms::SignatureHandlerRegistry;
use super::handler::MajikSignatureHandler;

type R<T> = MajikSignatureResult<T>;

/// Validates encoded public keys, private keys, and signatures against handler metadata.
pub struct SignatureValidator;

impl SignatureValidator {
    pub fn decode_canonical_base64(value: &str, field: &str, expected_bytes: usize) -> R<Vec<u8>> {
        let expected_chars = expected_bytes.div_ceil(3) * 4;
        if value.len() != expected_chars {
            return Err(MajikSignatureError::validation(
                format!("{field} must be canonical Base64 for exactly {expected_bytes} bytes"),
                Some(field),
            ));
        }
        let decoded = B64.decode(value).map_err(|error| {
            MajikSignatureError::validation_with_cause(
                format!("{field} must be canonical Base64"),
                Some(field),
                MajikSignatureError::with_cause("Base64 decoding failed", error),
            )
        })?;
        if decoded.len() != expected_bytes || B64.encode(&decoded) != value {
            return Err(MajikSignatureError::validation(
                format!("{field} must be canonical Base64 for exactly {expected_bytes} bytes"),
                Some(field),
            ));
        }
        Ok(decoded)
    }

    pub fn validate_public_key(algorithm: &str, value: &str, field: &str) -> R<Vec<u8>> {
        let info = SignatureHandlerRegistry::require(algorithm)?;
        Self::decode_canonical_base64(value, field, info.public_key_bytes)
    }

    pub fn validate_private_key(algorithm: &str, value: &[u8], field: &str) -> R<()> {
        let info = SignatureHandlerRegistry::require(algorithm)?;
        if value.len() != info.private_key_bytes {
            return Err(MajikSignatureError::key(format!(
                "{field} for {algorithm} must contain exactly {} bytes",
                info.private_key_bytes
            )));
        }
        Ok(())
    }

    pub fn validate_signature(algorithm: &str, value: &str, field: &str) -> R<Vec<u8>> {
        let info = SignatureHandlerRegistry::require(algorithm)?;
        Self::decode_canonical_base64(value, field, info.signature_bytes)
    }

    /// Validate canonical encodings and cryptographically verify using the registered primitive.
    pub fn verify(algorithm: &str, message: &[u8], signature: &str, public_key: &str) -> R<bool> {
        let signature = Self::validate_signature(algorithm, signature, "signature")?;
        let public_key = Self::validate_public_key(algorithm, public_key, "publicKey")?;
        MajikSignatureHandler::verify(algorithm, message, &signature, &public_key)
    }
}
