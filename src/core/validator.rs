//! Version-neutral validation helpers shared by V1 and V2 protocol implementations.

use crate::core::constants::{
    CONTENT_HASH_B64_LEN, MAX_CONTENT_TYPE_CHARS, MAX_TIMESTAMP_CHARS, SHA256_DIGEST_LEN,
};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{base64_to_bytes, bytes_to_base64};
use crate::core::time::is_valid_date;

type R<T = ()> = MajikSignatureResult<T>;

fn verr(message: impl Into<String>, field: Option<&str>) -> MajikSignatureError {
    MajikSignatureError::validation(message, field)
}

fn utf16_len(value: &str) -> usize {
    value.encode_utf16().count()
}

fn validate_bounded_string(value: &str, max_len: usize, field: &str) -> R {
    if value.trim().is_empty()
        || utf16_len(value) > max_len
        || value.chars().any(|ch| (ch as u32) <= 0x1f || ch == '\u{7f}')
    {
        return Err(verr(
            format!("{field} must be a non-empty string of at most {max_len} characters without control characters"),
            Some(field),
        ));
    }
    Ok(())
}

fn validate_timestamp(value: &str, field: &str) -> R {
    if value.len() > MAX_TIMESTAMP_CHARS || !is_valid_date(value) {
        return Err(verr(format!("{field} must be a valid ISO 8601 date string"), Some(field)));
    }
    Ok(())
}

/// Version-neutral assertions and bounded input checks used by protocol handlers.
pub struct CoreSignatureValidator;

impl CoreSignatureValidator {
    pub fn assert(condition: bool, message: &str, field: Option<&str>) -> R {
        if !condition {
            return Err(verr(message, field));
        }
        Ok(())
    }

    pub fn assert_defined<'a, T>(value: Option<&'a T>, field: &str) -> R<&'a T> {
        value.ok_or_else(|| {
            verr(format!("{field} is required and must not be null or undefined"), Some(field))
        })
    }

    pub fn assert_non_empty_string(value: &str, field: &str) -> R {
        if value.trim().is_empty() {
            return Err(verr(format!("{field} must be a non-empty string"), Some(field)));
        }
        Ok(())
    }

    pub fn assert_bytes(value: &[u8], field: &str, expected_len: Option<usize>) -> R {
        if let Some(len) = expected_len {
            if value.len() != len {
                return Err(verr(
                    format!("{field} must be exactly {len} bytes (got {})", value.len()),
                    Some(field),
                ));
            }
        }
        Ok(())
    }

    pub fn validate_content(content: &[u8]) -> R {
        Self::validate_content_field(content, "content")
    }

    pub fn validate_content_field(content: &[u8], field: &str) -> R {
        if content.is_empty() {
            return Err(verr(format!("{field} must not be empty"), Some(field)));
        }
        Ok(())
    }

    pub fn validate_timestamp_for_signing(value: &str) -> R {
        validate_timestamp(value, "timestamp")
    }

    pub fn validate_sha256_digest(value: &str, field: &str) -> R {
        let expected_chars = SHA256_DIGEST_LEN.div_ceil(3) * 4;
        if utf16_len(value) != expected_chars {
            return Err(verr(
                format!("{field} must be canonical base64 encoding of exactly {SHA256_DIGEST_LEN} bytes"),
                Some(field),
            ));
        }
        let decoded =
            base64_to_bytes(value).map_err(|_| verr(format!("{field} must be valid base64"), Some(field)))?;
        if decoded.len() != SHA256_DIGEST_LEN || bytes_to_base64(&decoded) != value {
            return Err(verr(
                format!("{field} must be canonical base64 encoding of exactly {SHA256_DIGEST_LEN} bytes"),
                Some(field),
            ));
        }
        Ok(())
    }

    pub fn validate_content_type(content_type: Option<&str>) -> R {
        match content_type {
            Some(value) => validate_bounded_string(value, MAX_CONTENT_TYPE_CHARS, "contentType"),
            None => Ok(()),
        }
    }

    pub fn validate_valid_until(value: Option<&str>) -> R {
        match value {
            Some(value) => validate_timestamp(value, "validUntil"),
            None => Ok(()),
        }
    }

    pub fn validate_session_context_hash(value: &str) -> R {
        if value.len() != CONTENT_HASH_B64_LEN {
            return Err(verr(
                "sessionContextHash must be a 44-character base64 SHA-256 digest",
                Some("sessionContextHash"),
            ));
        }
        let decoded = base64_to_bytes(value).map_err(|_| {
            verr("sessionContextHash must be a canonical base64 SHA-256 digest", Some("sessionContextHash"))
        })?;
        if decoded.len() != SHA256_DIGEST_LEN || bytes_to_base64(&decoded) != value {
            return Err(verr(
                "sessionContextHash must be a canonical base64 SHA-256 digest",
                Some("sessionContextHash"),
            ));
        }
        Ok(())
    }
}
