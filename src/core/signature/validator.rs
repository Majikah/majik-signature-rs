//! Structural and cryptographic validation for registered signature algorithms,
//! matching core/signature/validator.ts.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use zeroize::Zeroizing;

use super::algorithms::SignatureHandlerRegistry;
use super::handler::MajikSignatureHandler;

type R<T> = MajikSignatureResult<T>;

/// Validates public keys and signatures in raw-byte or canonical-Base64 form.
pub struct SignatureValidator;

impl SignatureValidator {
    fn decode_canonical_base64(value: &str, field: &str) -> R<Vec<u8>> {
        if value.is_empty() {
            return Err(MajikSignatureError::validation(
                format!("{field} must be canonical Base64"),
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
        if B64.encode(&decoded) != value {
            return Err(MajikSignatureError::validation(
                format!("{field} must be canonical Base64"),
                Some(field),
            ));
        }
        Ok(decoded)
    }

    /// Validate and copy a raw public key using the selected handler's exact size.
    pub fn validate_public_key_bytes(algorithm: &str, value: &[u8], field: &str) -> R<Vec<u8>> {
        let info = SignatureHandlerRegistry::require(algorithm)?;
        if value.len() != info.public_key_bytes {
            return Err(MajikSignatureError::key(format!(
                "{field} for {algorithm} must contain exactly {} bytes",
                info.public_key_bytes
            )));
        }
        Ok(value.to_vec())
    }

    /// Decode canonical Base64 and validate the selected handler's exact public-key size.
    pub fn validate_public_key(algorithm: &str, value: &str, field: &str) -> R<Vec<u8>> {
        let info = SignatureHandlerRegistry::require(algorithm)?;
        let expected_chars = info.public_key_bytes.div_ceil(3) * 4;
        if value.len() != expected_chars {
            return Err(MajikSignatureError::key(format!(
                "{field} for {algorithm} must be canonical Base64 encoding of exactly {} bytes",
                info.public_key_bytes
            )));
        }
        let decoded = Self::decode_canonical_base64(value, field)?;
        if decoded.len() != info.public_key_bytes {
            return Err(MajikSignatureError::key(format!(
                "{field} for {algorithm} must contain exactly {} bytes",
                info.public_key_bytes
            )));
        }
        Ok(decoded)
    }

    /// Decode canonical Base64 into zeroizing private-key storage.
    pub fn validate_private_key_base64(algorithm: &str, value: &str, field: &str) -> R<Zeroizing<Vec<u8>>> {
        let info = SignatureHandlerRegistry::require(algorithm)?;
        let expected_chars = info.private_key_bytes.div_ceil(3) * 4;
        if value.len() != expected_chars {
            return Err(MajikSignatureError::key(format!(
                "{field} for {algorithm} must be canonical Base64 encoding of exactly {} bytes",
                info.private_key_bytes
            )));
        }
        let decoded = Self::decode_canonical_base64(value, field)?;
        if decoded.len() != info.private_key_bytes {
            return Err(MajikSignatureError::key(format!(
                "{field} for {algorithm} must contain exactly {} bytes",
                info.private_key_bytes
            )));
        }
        Ok(Zeroizing::new(decoded))
    }

    /// Validate and return an owned, zeroizing copy of raw private-key material.
    pub fn validate_private_key_bytes(algorithm: &str, value: &[u8], field: &str) -> R<Zeroizing<Vec<u8>>> {
        let info = SignatureHandlerRegistry::require(algorithm)?;
        if value.len() != info.private_key_bytes {
            return Err(MajikSignatureError::key(format!(
                "{field} for {algorithm} must contain exactly {} bytes",
                info.private_key_bytes
            )));
        }
        Ok(Zeroizing::new(value.to_vec()))
    }

    /// Validate the size of borrowed private-key material without copying it.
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

    /// Validate and copy a raw signature using the selected handler's exact size.
    pub fn validate_signature_bytes(algorithm: &str, value: &[u8], field: &str) -> R<Vec<u8>> {
        let info = SignatureHandlerRegistry::require(algorithm)?;
        if !(info.signature_min_bytes..=info.signature_bytes).contains(&value.len()) {
            let message = if info.signature_min_bytes == info.signature_bytes {
                format!("{field} for {algorithm} must contain exactly {} bytes", info.signature_bytes)
            } else {
                format!(
                    "{field} for {algorithm} must contain between {} and {} bytes",
                    info.signature_min_bytes, info.signature_bytes
                )
            };
            return Err(MajikSignatureError::validation(message, Some(field)));
        }
        Ok(value.to_vec())
    }

    /// Decode canonical Base64 and validate the selected handler's exact signature size.
    pub fn validate_signature(algorithm: &str, value: &str, field: &str) -> R<Vec<u8>> {
        let info = SignatureHandlerRegistry::require(algorithm)?;
        let min_chars = info.signature_min_bytes.div_ceil(3) * 4;
        let max_chars = info.signature_bytes.div_ceil(3) * 4;
        if value.len() < min_chars || value.len() > max_chars {
            let message = if info.signature_min_bytes == info.signature_bytes {
                format!(
                    "{field} for {algorithm} must be canonical Base64 encoding of exactly {} bytes",
                    info.signature_bytes
                )
            } else {
                format!(
                    "{field} for {algorithm} must be canonical Base64 encoding of between {} and {} bytes",
                    info.signature_min_bytes, info.signature_bytes
                )
            };
            return Err(MajikSignatureError::validation(message, Some(field)));
        }
        let decoded = Self::decode_canonical_base64(value, field)?;
        if !(info.signature_min_bytes..=info.signature_bytes).contains(&decoded.len()) {
            let message = if info.signature_min_bytes == info.signature_bytes {
                format!("{field} for {algorithm} must contain exactly {} bytes", info.signature_bytes)
            } else {
                format!(
                    "{field} for {algorithm} must contain between {} and {} bytes",
                    info.signature_min_bytes, info.signature_bytes
                )
            };
            return Err(MajikSignatureError::validation(message, Some(field)));
        }
        Ok(decoded)
    }

    /// Validate raw key/signature bytes and cryptographically verify using the registered primitive.
    pub fn verify_bytes(algorithm: &str, message: &[u8], signature: &[u8], public_key: &[u8]) -> R<bool> {
        let public_key = Self::validate_public_key_bytes(algorithm, public_key, "publicKey")?;
        let signature = Self::validate_signature_bytes(algorithm, signature, "signature")?;
        MajikSignatureHandler::verify(algorithm, message, &signature, &public_key)
    }

    /// Validate canonical Base64 encodings and cryptographically verify using the registered primitive.
    pub fn verify(algorithm: &str, message: &[u8], signature: &str, public_key: &str) -> R<bool> {
        let public_key = Self::validate_public_key(algorithm, public_key, "publicKey")?;
        let signature = Self::validate_signature(algorithm, signature, "signature")?;
        MajikSignatureHandler::verify(algorithm, message, &signature, &public_key)
    }
}
