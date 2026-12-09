//! Canonical SignRoom session-context commitment helpers.

use serde::Serialize;

use crate::core::constants::MAJIK_SESSION_CONTEXT_DOMAIN;
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{base64_to_bytes, bytes_to_base64, hash_content};
use crate::core::text::trim_ecmascript_whitespace;

/// Authoritative values used to bind a SignRoom signature to a signing attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
/// Authoritative session, one-time challenge, and immutable policy values committed by a SignRoom signature.
pub struct MajikSessionSigningContext {
    pub session_id: String,
    pub challenge_id: String,
    /// Canonical base64 SHA-256 digest of the immutable policy snapshot.
    pub policy_hash: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalSessionContext<'a> {
    v: u8,
    session_id: &'a str,
    challenge_id: &'a str,
    policy_hash: &'a str,
}

fn validate_identifier(value: &str, field: &str) -> MajikSignatureResult<()> {
    if value.is_empty() || value.encode_utf16().count() > 256 || trim_ecmascript_whitespace(value) != value {
        return Err(MajikSignatureError::validation(
            format!(
                "{field} must be a non-empty string of at most 256 characters without surrounding whitespace"
            ),
            Some(field),
        ));
    }
    Ok(())
}

fn validate_policy_hash(value: &str) -> MajikSignatureResult<()> {
    if value.len() != 44 {
        return Err(MajikSignatureError::validation(
            "policyHash must be a base64-encoded SHA-256 digest",
            Some("policyHash"),
        ));
    }
    let decoded = base64_to_bytes(value).map_err(|_| {
        MajikSignatureError::validation(
            "policyHash must be a canonical base64-encoded SHA-256 digest",
            Some("policyHash"),
        )
    })?;
    if decoded.len() != 32 || bytes_to_base64(&decoded) != value {
        return Err(MajikSignatureError::validation(
            "policyHash must be a canonical base64-encoded SHA-256 digest",
            Some("policyHash"),
        ));
    }
    Ok(())
}

/// Build the base64 SHA-256 commitment signed by each SignRoom participant.
///
/// Property order and the domain separator are protocol constants shared with TypeScript.
pub fn build_session_context_hash(context: &MajikSessionSigningContext) -> MajikSignatureResult<String> {
    validate_identifier(&context.session_id, "sessionId")?;
    validate_identifier(&context.challenge_id, "challengeId")?;
    validate_policy_hash(&context.policy_hash)?;

    let canonical = CanonicalSessionContext {
        v: 1,
        session_id: &context.session_id,
        challenge_id: &context.challenge_id,
        policy_hash: &context.policy_hash,
    };
    let body = serde_json::to_vec(&canonical).expect("session context serialization is infallible");
    let mut bytes = Vec::with_capacity(MAJIK_SESSION_CONTEXT_DOMAIN.len() + body.len());
    bytes.extend_from_slice(MAJIK_SESSION_CONTEXT_DOMAIN.as_bytes());
    bytes.extend_from_slice(&body);
    Ok(bytes_to_base64(&hash_content(&bytes)))
}

/// Domain separator for algorithm-agile V2 SignRoom session-context commitments.
pub const MAJIK_SESSION_CONTEXT_V2_DOMAIN: &str = "majik-signature-session-context-v2:";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalSessionContextV2<'a> {
    v: u8,
    session_id: &'a str,
    challenge_id: &'a str,
    policy_hash: &'a str,
}

/// Build a typed V2 session-context commitment using the caller-selected hash.
///
/// The V2 canonical JSON object uses the same field order and identifier
/// validation as TypeScript. The policy snapshot remains a canonical
/// Base64-encoded SHA-256 value; the resulting context digest is algorithm agile.
pub fn build_session_context_hash_v2(
    context: &MajikSessionSigningContext,
    hash_algorithm: Option<crate::core::hash::HashAlgorithmId>,
) -> MajikSignatureResult<crate::core::hash::MajikHash> {
    validate_identifier(&context.session_id, "sessionId")?;
    validate_identifier(&context.challenge_id, "challengeId")?;
    validate_policy_hash(&context.policy_hash)?;

    let canonical = CanonicalSessionContextV2 {
        v: 2,
        session_id: &context.session_id,
        challenge_id: &context.challenge_id,
        policy_hash: &context.policy_hash,
    };
    let body = serde_json::to_vec(&canonical).expect("session context serialization is infallible");
    let mut bytes = Vec::with_capacity(MAJIK_SESSION_CONTEXT_V2_DOMAIN.len() + body.len());
    bytes.extend_from_slice(MAJIK_SESSION_CONTEXT_V2_DOMAIN.as_bytes());
    bytes.extend_from_slice(&body);

    Ok(crate::core::hash::MajikHash::digest(&bytes, hash_algorithm.unwrap_or_default()))
}

#[cfg(test)]
mod identifier_whitespace_tests {
    use super::validate_identifier;

    #[test]
    fn matches_ecmascript_trim_for_bom_and_next_line() {
        assert!(validate_identifier("\u{0085}session\u{0085}", "sessionId").is_ok());
        assert!(validate_identifier("\u{feff}session", "sessionId").is_err());
        assert!(validate_identifier("session\u{feff}", "challengeId").is_err());
    }
}

#[cfg(test)]
mod v2_tests {
    use super::*;
    use crate::core::hash::{HashAlgorithmId, MajikHash};

    fn context() -> MajikSessionSigningContext {
        MajikSessionSigningContext {
            session_id: "session-v2-context".into(),
            challenge_id: "challenge-v2-1".into(),
            policy_hash: bytes_to_base64(&hash_content(b"policy-v2")),
        }
    }

    #[test]
    fn builds_deterministic_v2_hash_with_default_and_selected_algorithms() {
        let context = context();
        let first = build_session_context_hash_v2(&context, None).unwrap();
        let second = build_session_context_hash_v2(&context, None).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.alg(), HashAlgorithmId::Sha256);

        let sha3 = build_session_context_hash_v2(&context, Some(HashAlgorithmId::Sha3_512)).unwrap();
        assert_eq!(sha3.alg(), HashAlgorithmId::Sha3_512);
        assert_eq!(sha3.byte_length(), HashAlgorithmId::Sha3_512.digest_length_bytes());
        assert!(!first.equals(&sha3));
    }

    #[test]
    fn changes_when_any_authoritative_context_field_changes() {
        let original = context();
        let expected = build_session_context_hash_v2(&original, None).unwrap();

        let mut changed_session = original.clone();
        changed_session.session_id.push_str("-changed");
        assert!(!expected.equals(&build_session_context_hash_v2(&changed_session, None).unwrap()));

        let mut changed_challenge = original.clone();
        changed_challenge.challenge_id.push_str("-changed");
        assert!(!expected.equals(&build_session_context_hash_v2(&changed_challenge, None).unwrap()));

        let mut changed_policy = original;
        changed_policy.policy_hash = bytes_to_base64(&hash_content(b"changed-policy"));
        assert!(!expected.equals(&build_session_context_hash_v2(&changed_policy, None).unwrap()));
    }

    #[test]
    fn retains_typescript_canonical_field_order_and_domain() {
        let value = context();
        // Match JavaScript JSON.stringify property insertion order exactly.
        let canonical = format!(
            r#"{{"v":2,"sessionId":"{}","challengeId":"{}","policyHash":"{}"}}"#,
            value.session_id, value.challenge_id, value.policy_hash
        );
        let mut bytes = MAJIK_SESSION_CONTEXT_V2_DOMAIN.as_bytes().to_vec();
        bytes.extend_from_slice(canonical.as_bytes());
        let expected = MajikHash::digest(&bytes, HashAlgorithmId::Sha256);
        assert!(expected.equals(&build_session_context_hash_v2(&value, None).unwrap()));
    }

    #[test]
    fn rejects_invalid_v2_context_inputs() {
        let mut invalid = context();
        invalid.session_id = " session".into();
        assert!(build_session_context_hash_v2(&invalid, None).is_err());

        let mut invalid = context();
        invalid.policy_hash.push('=');
        assert!(build_session_context_hash_v2(&invalid, None).is_err());
    }
}
