//! V2 SignRoom must bind every signer to an authoritative, one-time session context.

mod common;

use std::collections::HashMap;

use common::new_key;
use majik_signature::core::hash::{bytes_to_base64, hash_content, HashAlgorithmId};
use majik_signature::core::session_context::MajikSessionSigningContext;
use majik_signature::protocol::v1::types::TsaDigestScope;
use majik_signature::protocol::v2::embed::EnvelopeInputV2;
use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
use majik_signature::protocol::v2::types::{
    SessionFileSignOptionsV2, SessionFileVerifyOptionsV2, SignTsaOptionsV2, TsaIdentityV2,
};
use majik_signature::protocol::v2::{
    MajikSignatureEmbedV2, MajikSignatureEnvelopeV2, MajikSignatureSessionV2,
};
use majik_signature::DEFAULT_SIGNATURE_ALGORITHMS;

fn context(challenge_id: &str) -> MajikSessionSigningContext {
    MajikSessionSigningContext {
        session_id: "signroom-session-parity".into(),
        challenge_id: challenge_id.into(),
        policy_hash: bytes_to_base64(&hash_content(b"immutable SignRoom policy")),
    }
}

fn sign_options(
    context: MajikSessionSigningContext,
    existing_envelope: Option<EnvelopeInputV2>,
) -> SessionFileSignOptionsV2 {
    SessionFileSignOptionsV2 {
        session_context: context,
        algorithms: Some(DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|value| (*value).to_string()).collect()),
        hash_algorithm: None,
        content_type: Some("text/plain".into()),
        timestamp: Some("2026-12-09T04:00:00.000Z".into()),
        mime_type: Some("text/plain".into()),
        valid_until: None,
        policy: None,
        expected_signers: None,
        existing_envelope,
        file_version: None,
        message: None,
        tsa: None,
        trusted_tsa_signer: None,
    }
}

#[test]
fn v2_signroom_multi_participant_file_verifies_with_distinct_authoritative_contexts() {
    let issuer = new_key("signroom-v2-issuer");
    let participant = new_key("signroom-v2-participant");
    let content = b"Immutable SignRoom V2 session document bytes";
    let issuer_context = context("challenge-issuer-once");
    let participant_context = context("challenge-participant-once");

    let first =
        MajikSignatureSessionV2::sign_file(content, &issuer, &sign_options(issuer_context.clone(), None))
            .unwrap();
    assert_eq!(first.envelope.version, 2);
    assert_eq!(first.envelope.signatures.len(), 1);
    assert!(!first.mjksig.is_empty());

    let second = MajikSignatureSessionV2::sign_file(
        content,
        &participant,
        &sign_options(
            participant_context.clone(),
            Some(EnvelopeInputV2::Json(Box::new(first.envelope.clone()))),
        ),
    )
    .unwrap();
    assert_eq!(second.envelope.signatures.len(), 2);

    let algorithms: Vec<String> =
        DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|value| (*value).to_string()).collect();
    let issuer_trust = MajikSignatureEmbedV2::expected_signer_from_key(&issuer, &algorithms).unwrap();
    let participant_trust =
        MajikSignatureEmbedV2::expected_signer_from_key(&participant, &algorithms).unwrap();
    let participant_signer_id = participant_trust.signer_id.clone();
    let options = SessionFileVerifyOptionsV2 {
        expected_session_contexts: HashMap::from([
            (issuer_trust.signer_id.clone(), issuer_context.clone()),
            (participant_trust.signer_id.clone(), participant_context.clone()),
        ]),
        expected_signer_public_keys: HashMap::from([
            (issuer_trust.signer_id.clone(), issuer_trust),
            (participant_trust.signer_id.clone(), participant_trust),
        ]),
        mime_type: Some("text/plain".into()),
        ..Default::default()
    };

    let verified = MajikSignatureSessionV2::verify_file(
        content,
        &EnvelopeInputV2::Mjksig(second.mjksig.clone()),
        &options,
    )
    .unwrap();
    assert!(verified.valid, "{:?}", verified.reason);
    assert_eq!(verified.results.len(), 2);
    assert!(verified.results.iter().all(|entry| entry.valid));
    assert_eq!(verified.tsa_results.len(), 2);
    assert!(verified.tsa_results.iter().all(|entry| !entry.present && entry.valid));

    let mut reused_challenge = options.clone();
    reused_challenge.expected_session_contexts.insert(participant_signer_id, issuer_context.clone());
    let rejected = MajikSignatureSessionV2::verify_file(
        content,
        &EnvelopeInputV2::Mjksig(second.mjksig.clone()),
        &reused_challenge,
    )
    .unwrap();
    assert!(!rejected.valid);
    assert!(rejected.reason.as_deref().unwrap_or_default().contains("distinct one-time challenge"));

    let tampered = b"Immutable SignRoom V2 session document tampered";
    let rejected_content =
        MajikSignatureSessionV2::verify_file(tampered, &EnvelopeInputV2::Mjksig(second.mjksig), &options)
            .unwrap();
    assert!(!rejected_content.valid);
    assert!(rejected_content.reason.as_deref().unwrap_or_default().contains("latest v2 FileVersion"));
}

#[test]
fn v2_signroom_file_supports_pinned_signature_scope_tsa_attestation() {
    let signer_key = new_key("signroom-v2-tsa-signer");
    let tsa_key = new_key("signroom-v2-tsa-authority");
    let content = b"SignRoom V2 document with a pinned TSA attestation";
    let context = context("challenge-v2-tsa-once");
    let algorithms: Vec<String> =
        DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|value| (*value).to_string()).collect();

    let base = MajikSignatureSessionV2::sign_file(content, &signer_key, &sign_options(context.clone(), None))
        .unwrap();
    let participant_record = MajikSignatureRecordV2::from_json(base.signature.clone()).unwrap();
    let request = participant_record
        .build_tsa_request_payload(Some(TsaDigestScope::Signature), Some(HashAlgorithmId::Sha512))
        .unwrap();

    let tsa_trust = MajikSignatureEmbedV2::expected_signer_from_key(&tsa_key, &algorithms).unwrap();
    let tsa_identity = TsaIdentityV2 {
        id: "tsa.majikah.solutions".into(),
        signer_fingerprint: tsa_key.fingerprint().to_string(),
    };
    let tsa_options = SignTsaOptionsV2 {
        timestamp: Some("2026-12-09T04:05:00.000Z".into()),
        nonce: Some(bytes_to_base64(&[0x5a; 32])),
        id: Some("signroom-v2-tsa-token".into()),
        algorithms: Some(algorithms.clone()),
        hash_algorithm: Some(HashAlgorithmId::Sha512),
    };
    let token =
        MajikSignatureRecordV2::sign_tsa(&request, &tsa_key, tsa_identity, Some(&tsa_options)).unwrap();

    let attested = participant_record.with_tsa(token, Some(&tsa_trust)).unwrap();
    let mut envelope_json = base.envelope.clone();
    let signature_slot = envelope_json
        .signatures
        .iter_mut()
        .find(|record| record.signer_id == attested.signer_id())
        .expect("the original participant signature must be in the envelope");
    *signature_slot = attested.to_json();
    let envelope = MajikSignatureEnvelopeV2::from_json(envelope_json).unwrap();
    let sidecar = envelope.to_mjksig_bytes().unwrap();

    let signer_trust = MajikSignatureEmbedV2::expected_signer_from_key(&signer_key, &algorithms).unwrap();
    let verify_options = SessionFileVerifyOptionsV2 {
        expected_session_contexts: HashMap::from([(signer_trust.signer_id.clone(), context)]),
        expected_signer_public_keys: HashMap::from([(signer_trust.signer_id.clone(), signer_trust)]),
        mime_type: Some("text/plain".into()),
        trusted_tsa_public_keys: Some(tsa_trust),
        require_tsa: Some(true),
        require_trusted_tsa: Some(true),
        ..Default::default()
    };
    let verified = MajikSignatureSessionV2::verify_file(
        content,
        &EnvelopeInputV2::Mjksig(sidecar),
        &verify_options,
    )
    .unwrap();

    assert!(verified.valid, "{:?}", verified.reason);
    assert_eq!(verified.tsa_results.len(), 1);
    assert!(verified.tsa_results[0].present);
    assert!(verified.tsa_results[0].valid);
    assert!(verified.tsa_results[0].trusted);
}
