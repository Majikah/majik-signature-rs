//! V2 SignRoom session-bound signing and verification.
//!
//! Mirrors the TypeScript `protocol/v2/session.ts` file lifecycle. Rust
//! accepts byte slices rather than browser Blob objects, while preserving the
//! same session-context, participant-scope, revision, trust, and TSA rules.

use std::collections::HashSet;

use jiff::Timestamp;
use majik_key::MajikKey;

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{HashAlgorithmId, MajikHash};
use crate::core::session_context::{
    build_session_context_hash_v2, MajikSessionSigningContext, MAJIK_SESSION_CONTEXT_V2_DOMAIN,
};
use crate::protocol::v2::embed::{
    EnvelopeInputV2, MajikSignatureEmbedV2, SignFileDetachedV2Result, SignFileV2Options,
};
use crate::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use crate::protocol::v2::signature::MajikSignatureRecordV2;
use crate::protocol::v2::types::{
    ExpectedSignerV2, IntegrityResultV2, MajikSignatureV2JSON, PolicyIntegrityV2, SessionFileSignOptionsV2,
    SessionFileTsaVerificationResultV2, SessionFileVerificationResultV2, SignOptionsV2, VerificationResultV2,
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

/// Result of creating a detached V2 SignRoom file signature.
#[derive(Debug, Clone)]
pub struct SessionFileSignResultV2 {
    /// Clean file bytes without an embedded envelope.
    pub blob: Vec<u8>,
    /// Updated V2 envelope containing the session-bound participant signature.
    pub envelope: crate::protocol::v2::types::MultiSigEnvelopeV2JSON,
    /// V2 signature record created for this participant.
    pub signature: MajikSignatureV2JSON,
    /// Complete detached .mjksig container.
    pub mjksig: Vec<u8>,
    /// Name of the file-format handler used to prepare the document.
    pub handler: String,
    /// MIME type resolved for the document.
    pub mime_type: String,
    /// Digest of the canonical session context committed into the signature.
    pub session_context_hash: crate::core::hash::MajikHashJSON,
}

/// V2 SignRoom session-bound operations for raw content and detached files.
#[derive(Debug, Clone, Copy, Default)]
pub struct MajikSignatureSessionV2;

fn invalid_result(record: &MajikSignatureV2JSON, reason: impl Into<String>) -> VerificationResultV2 {
    VerificationResultV2 {
        valid: false,
        signer_id: Some(record.signer_id.clone()),
        content_hash: Some(record.content_hash.clone()),
        algorithms: Some(record.signatures.iter().map(|entry| entry.alg.clone()).collect()),
        timestamp: record.timestamp.clone(),
        content_type: record.content_type.clone(),
        expired: None,
        reason: Some(reason.into()),
    }
}

fn same_key_set(
    left: &[crate::protocol::v2::types::SignerKeyEntry],
    right: &[crate::protocol::v2::types::SignerKeyEntry],
) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut left = left.to_vec();
    let mut right = right.to_vec();
    left.sort_by(|a, b| a.id.cmp(&b.id));
    right.sort_by(|a, b| a.id.cmp(&b.id));
    left == right
}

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
        let data = record.to_json();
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

    /// Create a detached session-bound file signature and its .mjksig sidecar.
    ///
    /// The session-context digest is always derived here; callers cannot pass an
    /// arbitrary digest in its place. Optional TSA evidence is attached to the
    /// participant record before the final container is emitted.
    pub fn sign_file(
        file: &[u8],
        key: &MajikKey,
        options: &SessionFileSignOptionsV2,
    ) -> R<SessionFileSignResultV2> {
        let context_hash = build_session_context_hash_v2(&options.session_context, options.hash_algorithm)?;
        let embed_options = SignFileV2Options {
            algorithms: options.algorithms.clone(),
            hash_algorithm: options.hash_algorithm,
            content_type: options.content_type.clone(),
            timestamp: options.timestamp.clone(),
            valid_until: options.valid_until.clone(),
            session_context_hash: Some(context_hash.clone()),
            existing_envelope: options.existing_envelope.clone(),
            file_version: options.file_version.clone(),
            message: options.message.clone(),
            mime_type: options.mime_type.clone(),
            force_fallback: false,
            policy: options.policy.clone(),
            expected_signers: options.expected_signers.clone(),
        };
        let signed: SignFileDetachedV2Result =
            MajikSignatureEmbedV2::sign_file_detached(file, key, Some(&embed_options))?;

        let signature = match options.tsa.as_ref() {
            Some(timestamp) => {
                signed.signature.with_tsa(timestamp.clone(), options.trusted_tsa_signer.as_ref())?
            }
            None => signed.signature,
        };

        let mut envelope_json = signed.envelope;
        let signature_slot = envelope_json
            .signatures
            .iter_mut()
            .find(|entry| entry.signer_id == signature.signer_id())
            .ok_or_else(|| {
                MajikSignatureError::validation(
                    "Signed session participant is missing from its envelope",
                    Some("signatures"),
                )
            })?;
        *signature_slot = signature.to_json();

        let envelope = MajikSignatureEnvelopeV2::from_json(envelope_json)?;
        let mjksig = envelope.to_mjksig_bytes()?;
        Ok(SessionFileSignResultV2 {
            blob: signed.blob,
            envelope: envelope.to_json(),
            signature: signature.to_json(),
            mjksig,
            handler: signed.handler,
            mime_type: signed.mime_type,
            session_context_hash: context_hash.to_json(),
        })
    }

    /// Verify every participant, authoritative session scope, envelope integrity,
    /// revision state, and configured TSA policy for a detached SignRoom file.
    pub fn verify_file(
        file: &[u8],
        envelope_input: &EnvelopeInputV2,
        options: &crate::protocol::v2::types::SessionFileVerifyOptionsV2,
    ) -> R<SessionFileVerificationResultV2> {
        let envelope = match envelope_input {
            EnvelopeInputV2::Envelope(value) => (**value).clone(),
            EnvelopeInputV2::Json(value) => MajikSignatureEnvelopeV2::from_json((**value).clone())?,
            EnvelopeInputV2::Mjksig(bytes) => MajikSignatureEnvelopeV2::from_mjksig(bytes)?,
        };
        let envelope_json = envelope.to_json();
        let signatures = envelope.signatures();
        let empty = signatures.is_empty();
        let versions = envelope_json.file_versions.as_deref().unwrap_or_default();

        let latest_content_matches = versions
            .last()
            .map(|latest| {
                MajikHash::from_json(&latest.content_hash)
                    .map(|expected| MajikHash::digest(file, expected.alg()).equals(&expected))
            })
            .transpose()?
            .unwrap_or(true);
        let latest_revision_signed = versions
            .last()
            .map(|latest| {
                signatures.iter().any(|signature| {
                    signature.signer_id() == latest.created_by.as_deref().unwrap_or_default()
                        && signature.to_json().timestamp == latest.timestamp
                        && signature.content_hash().is_ok_and(|hash| {
                            MajikHash::from_json(&latest.content_hash)
                                .is_ok_and(|latest_hash| hash.equals(&latest_hash))
                        })
                })
            })
            .unwrap_or(true);

        let contexts = signatures
            .iter()
            .filter_map(|signature| options.expected_session_contexts.get(signature.signer_id()))
            .collect::<Vec<_>>();
        let scope_reason = if contexts.len() != signatures.len() {
            None
        } else {
            let session_ids =
                contexts.iter().map(|context| context.session_id.as_str()).collect::<HashSet<_>>();
            let policy_hashes =
                contexts.iter().map(|context| context.policy_hash.as_str()).collect::<HashSet<_>>();
            let challenge_ids =
                contexts.iter().map(|context| context.challenge_id.as_str()).collect::<Vec<_>>();
            if session_ids.len() != 1 {
                Some("All participant signatures must belong to the same SignRoom session")
            } else if policy_hashes.len() != 1 {
                Some("All participant signatures must commit to the same immutable session policy")
            } else if challenge_ids.iter().copied().collect::<HashSet<_>>().len() != challenge_ids.len() {
                Some("Each participant must use a distinct one-time challenge")
            } else {
                None
            }
        };

        let mut results = Vec::with_capacity(signatures.len());
        for signature in signatures {
            let record = signature.to_json();
            let Some(trusted_signer) = options.expected_signer_public_keys.get(signature.signer_id()) else {
                results.push(invalid_result(
                    &record,
                    format!("No trusted public keys were supplied for signer {}", signature.signer_id()),
                ));
                continue;
            };
            let Some(context) = options.expected_session_contexts.get(signature.signer_id()) else {
                results.push(invalid_result(
                    &record,
                    format!(
                        "No authoritative session context was supplied for signer {}",
                        signature.signer_id()
                    ),
                ));
                continue;
            };
            if let Some(reason) = scope_reason {
                results.push(invalid_result(&record, reason));
                continue;
            }

            let expected_context = match build_session_context_hash_v2(
                context,
                record
                    .session_context_hash
                    .as_ref()
                    .and_then(|hash| HashAlgorithmId::parse(&hash.alg).ok())
                    .or(Some(HashAlgorithmId::Sha256)),
            ) {
                Ok(hash) => hash,
                Err(error) => {
                    results
                        .push(invalid_result(&record, format!("Invalid expected session context: {error}")));
                    continue;
                }
            };
            let session_context_matches = record
                .session_context_hash
                .as_ref()
                .and_then(|hash| MajikHash::from_json(hash).ok())
                .is_some_and(|hash| hash.equals(&expected_context));
            if !session_context_matches {
                results.push(invalid_result(
                    &record,
                    "Signature session context does not match the authoritative session, challenge, and policy",
                ));
                continue;
            }

            if let Some(policy) = envelope_json.policy.as_ref() {
                if let crate::protocol::v2::types::EnvelopeSignerRuleV2::Allowlist { allowed_signers } =
                    &policy.signers
                {
                    let allowed = allowed_signers.iter().any(|entry| {
                        entry.signer_id == signature.signer_id() && same_key_set(&entry.keys, &record.keys)
                    });
                    if !allowed {
                        results.push(invalid_result(
                            &record,
                            "Signer is not authorized by the v2 envelope allowlist",
                        ));
                        continue;
                    }
                }
            }

            let trusted_record = ExpectedSignerV2 {
                signer_id: trusted_signer.signer_id.clone(),
                keys: trusted_signer.keys.clone(),
            };
            let content_hash = MajikHash::from_json(&record.content_hash)?;
            let supplied_hash = MajikHash::digest(file, content_hash.alg());
            let verified = if supplied_hash.equals(&content_hash) {
                signature.verify(file, &trusted_record, options.now)?
            } else if record.version_chain_hash.is_some() && !versions.is_empty() {
                signature.verify_commitment(&trusted_record, options.now)?
            } else {
                invalid_result(
                    &record,
                    "Signature content hash does not match the supplied file and no revision history is available",
                )
            };
            results.push(verified);
        }

        let mut tsa_results = Vec::with_capacity(signatures.len());
        for signature in signatures {
            let record = signature.to_json();
            if record.tsa.is_none() {
                let required = options.require_tsa.unwrap_or(false);
                tsa_results.push(SessionFileTsaVerificationResultV2 {
                    signer_id: record.signer_id,
                    present: false,
                    valid: !required,
                    trusted: false,
                    reason: required
                        .then(|| "A TSA attestation is required for this participant".to_string()),
                });
                continue;
            }
            let tsa = signature.verify_tsa(options.trusted_tsa_public_keys.as_ref())?;
            tsa_results.push(SessionFileTsaVerificationResultV2 {
                signer_id: record.signer_id,
                present: true,
                valid: tsa.valid,
                trusted: tsa.trusted,
                reason: tsa.reason,
            });
        }

        let policy_integrity: PolicyIntegrityV2 = envelope.verify_policy_integrity();
        let version_chain_integrity = envelope.verify_version_chain_integrity();
        let seal_integrity: IntegrityResultV2 = if envelope.is_sealed() {
            envelope.verify_seal()
        } else {
            IntegrityResultV2 { valid: true, reason: None }
        };
        let trusted_tsa_valid = !options.require_trusted_tsa.unwrap_or(false)
            || tsa_results.iter().all(|result| result.present && result.valid && result.trusted);
        let tsa_valid = tsa_results.iter().all(|result| result.valid);
        let valid = !empty
            && latest_content_matches
            && latest_revision_signed
            && results.iter().all(|result| result.valid)
            && policy_integrity.valid
            && version_chain_integrity.valid
            && seal_integrity.valid
            && tsa_valid
            && trusted_tsa_valid;

        let reason = if empty {
            Some("Session envelope contains no participant signatures".to_string())
        } else if !latest_content_matches {
            Some("Current file bytes do not match the latest v2 FileVersion".to_string())
        } else if !latest_revision_signed {
            Some("The latest v2 FileVersion is not signed by its recorded creator".to_string())
        } else {
            results
                .iter()
                .find(|result| !result.valid)
                .and_then(|result| result.reason.clone())
                .or_else(|| policy_integrity.reason.clone())
                .or_else(|| version_chain_integrity.reason.clone())
                .or_else(|| seal_integrity.reason.clone())
                .or_else(|| {
                    tsa_results.iter().find(|result| !result.valid).and_then(|result| result.reason.clone())
                })
                .or_else(|| {
                    (!trusted_tsa_valid).then(|| {
                        "Every TSA attestation must verify against the trusted TSA public key".to_string()
                    })
                })
        };

        Ok(SessionFileVerificationResultV2 {
            valid,
            results,
            tsa_results,
            policy_integrity,
            version_chain_integrity,
            seal_integrity,
            reason,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::hash::{bytes_to_base64, hash_content};

    fn context(challenge_id: &str) -> MajikSessionSigningContext {
        MajikSessionSigningContext {
            session_id: "session-v2".into(),
            challenge_id: challenge_id.into(),
            policy_hash: bytes_to_base64(&hash_content(b"policy")),
        }
    }

    #[test]
    fn exposes_the_same_v2_context_domain_and_builder_as_core() {
        let context = context("challenge-v2");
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
        let error = bind_session_context(&context("challenge-v2"), Some(&options)).unwrap_err();
        assert!(error.to_string().contains("must not be supplied directly"));
    }
}
