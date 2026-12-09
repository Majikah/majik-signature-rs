//! V2 SignRoom session-bound signing and verification.
//!
//! Mirrors the trusted-context portion of TypeScript `protocol/v2/session.ts`.
//! This Rust layer operates on byte slices rather than browser `Blob` objects;
//! format-aware embedded/detached file orchestration remains a separate port.
//!
//! A session context is authoritative caller input. The helper derives the
//! context commitment itself, writes it into the V2 signing payload, and
//! verifies it against an independently supplied expected context before
//! accepting the underlying algorithm-tagged signature.

use jiff::Timestamp;
use majik_key::MajikKey;

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{HashAlgorithmId, MajikHash};
use crate::core::session_context::{
    build_session_context_hash_v2, MajikSessionSigningContext, MAJIK_SESSION_CONTEXT_V2_DOMAIN,
};
use crate::protocol::v2::signature::MajikSignatureRecordV2;
use crate::protocol::v2::types::{
    ExpectedSignerV2, MajikSignatureV2JSON, SignOptionsV2, VerificationResultV2,
};

type R<T> = MajikSignatureResult<T>;

fn bind_session_context(
    context: &MajikSessionSigningContext,
    options: Option<&SignOptionsV2>,
) -> R<SignOptionsV2> {
    let mut resolved = options.cloned().unwrap_or_default();
    if resolved.session_context_hash.is_some() {
        return Err(MajikSignatureError::validation(
            "sessionContextHash is derived from sessionContext and must not be supplied directly",
            Some("sessionContextHash"),
        ));
    }
    resolved.session_context_hash = Some(build_session_context_hash_v2(context, resolved.hash_algorithm)?);
    Ok(resolved)
}

/// Result of checking a V2 session-bound signature against authoritative context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionVerificationResultV2 {
    /// True only when both the context commitment and cryptographic signature verify.
    pub valid: bool,
    /// Whether the signed context commitment matched the expected session context.
    pub session_context_valid: bool,
    /// Underlying trusted-key signature verification result when context matched.
    pub signature: Option<VerificationResultV2>,
    /// Diagnostic reason when the context or signature failed.
    pub reason: Option<String>,
}

/// V2 SignRoom session-bound raw-content operations.
///
/// File-format embedding and detached sidecar workflows are deliberately
/// implemented by the format orchestration layer, not by this type.
#[derive(Debug, Clone, Copy, Default)]
pub struct MajikSignatureSessionV2;

impl MajikSignatureSessionV2 {
    /// Domain separator used by V2 SignRoom context commitments.
    pub const CONTEXT_DOMAIN: &'static str = MAJIK_SESSION_CONTEXT_V2_DOMAIN;

    /// Derive the context commitment using SHA-256 by default or a selected hash.
    pub fn build_context_hash(
        context: &MajikSessionSigningContext,
        hash_algorithm: Option<HashAlgorithmId>,
    ) -> R<MajikHash> {
        build_session_context_hash_v2(context, hash_algorithm)
    }

    /// Sign content while deriving and binding the authoritative session context.
    ///
    /// A caller-supplied `session_context_hash` is rejected so it cannot
    /// override or bypass the context-derived value.
    pub fn sign(
        content: &[u8],
        key: &MajikKey,
        context: &MajikSessionSigningContext,
        options: Option<&SignOptionsV2>,
    ) -> R<MajikSignatureRecordV2> {
        let resolved = bind_session_context(context, options)?;
        MajikSignatureRecordV2::sign(content, key, Some(&resolved))
    }

    /// Verify authoritative session context first, then verify every declared signature
    /// against the caller-supplied trusted key set.
    ///
    /// Missing or mismatched context is a verification failure, not a parser error
    /// and never falls back to V1 semantics.
    pub fn verify(
        content: &[u8],
        record: &MajikSignatureRecordV2,
        context: &MajikSessionSigningContext,
        expected_signer: &ExpectedSignerV2,
        now: Option<Timestamp>,
    ) -> R<SessionVerificationResultV2> {
        let data: MajikSignatureV2JSON = record.to_json();
        let Some(signed_context) = data.session_context_hash.as_ref() else {
            return Ok(SessionVerificationResultV2 {
                valid: false,
                session_context_valid: false,
                signature: None,
                reason: Some("V2 signature is not bound to a SignRoom session context".into()),
            });
        };

        let signed_hash = MajikHash::from_json(signed_context)?;
        let expected_hash = build_session_context_hash_v2(context, Some(signed_hash.alg()))?;
        if !signed_hash.equals(&expected_hash) {
            return Ok(SessionVerificationResultV2 {
                valid: false,
                session_context_valid: false,
                signature: None,
                reason: Some(
                    "Signed session context does not match the authoritative session context".into(),
                ),
            });
        }

        let signature = record.verify(content, expected_signer, now)?;
        let valid = signature.valid;
        let reason = signature.reason.clone();
        Ok(SessionVerificationResultV2 {
            valid,
            session_context_valid: true,
            signature: Some(signature),
            reason,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::hash::{bytes_to_base64, hash_content};

    fn context() -> MajikSessionSigningContext {
        MajikSessionSigningContext {
            session_id: "session-v2".into(),
            challenge_id: "challenge-v2".into(),
            policy_hash: bytes_to_base64(&hash_content(b"policy")),
        }
    }

    #[test]
    fn exposes_the_same_v2_context_domain_and_builder_as_core() {
        let context = context();
        let core = build_session_context_hash_v2(&context, None).unwrap();
        let protocol = MajikSignatureSessionV2::build_context_hash(&context, None).unwrap();
        assert!(core.equals(&protocol));
        assert_eq!(MajikSignatureSessionV2::CONTEXT_DOMAIN, "majik-signature-session-context-v2:");
    }

    #[test]
    fn rejects_untrusted_direct_session_hash_override() {
        let options = SignOptionsV2 {
            session_context_hash: Some(MajikHash::digest(
                b"not-derived-from-context",
                HashAlgorithmId::Sha256,
            )),
            ..Default::default()
        };
        let error = bind_session_context(&context(), Some(&options)).unwrap_err();
        assert!(error.to_string().contains("must not be supplied directly"));
    }
}
