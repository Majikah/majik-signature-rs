//! V2 SignRoom must bind every signer to an authoritative, one-time session context.

mod common;

use std::collections::HashMap;

use common::new_key;
use majik_signature::core::hash::{bytes_to_base64, hash_content, HashAlgorithmId, MajikHash};
use majik_signature::core::session_context::MajikSessionSigningContext;
use majik_signature::protocol::v1::types::TsaDigestScope;
use majik_signature::protocol::v2::embed::EnvelopeInputV2;
use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
use majik_signature::protocol::v2::types::{
    EnvelopeAlgorithmRuleV2, EnvelopePolicyOptionsV2, EnvelopeSignerRuleV2, FileVersionV2Input,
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
    sign_options_with_profile(
        context,
        existing_envelope,
        DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|value| (*value).to_string()).collect(),
        None,
        None,
    )
}

fn sign_options_with_profile(
    context: MajikSessionSigningContext,
    existing_envelope: Option<EnvelopeInputV2>,
    algorithms: Vec<String>,
    policy: Option<EnvelopePolicyOptionsV2>,
    file_version: Option<FileVersionV2Input>,
) -> SessionFileSignOptionsV2 {
    SessionFileSignOptionsV2 {
        session_context: context,
        algorithms: Some(algorithms),
        hash_algorithm: None,
        content_type: Some("text/plain".into()),
        timestamp: Some("2026-12-09T04:00:00.000Z".into()),
        mime_type: Some("text/plain".into()),
        valid_until: None,
        policy,
        expected_signers: None,
        existing_envelope,
        file_version,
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
    reused_challenge.expected_session_contexts.insert(participant_signer_id.clone(), issuer_context.clone());
    let rejected = MajikSignatureSessionV2::verify_file(
        content,
        &EnvelopeInputV2::Mjksig(second.mjksig.clone()),
        &reused_challenge,
    )
    .unwrap();
    assert!(!rejected.valid);
    assert!(rejected.reason.as_deref().unwrap_or_default().contains("distinct one-time challenge"));

    let mut wrong_session = options.clone();
    let mut context_with_wrong_session = participant_context.clone();
    context_with_wrong_session.session_id = "another-session".into();
    wrong_session.expected_session_contexts.insert(participant_signer_id.clone(), context_with_wrong_session);
    let rejected = MajikSignatureSessionV2::verify_file(
        content,
        &EnvelopeInputV2::Mjksig(second.mjksig.clone()),
        &wrong_session,
    )
    .unwrap();
    assert!(!rejected.valid);
    assert!(rejected.reason.as_deref().unwrap_or_default().contains("same SignRoom session"));

    let mut wrong_policy = options.clone();
    let mut context_with_wrong_policy = participant_context.clone();
    context_with_wrong_policy.policy_hash = "different-policy-commitment".into();
    wrong_policy.expected_session_contexts.insert(participant_signer_id.clone(), context_with_wrong_policy);
    let rejected = MajikSignatureSessionV2::verify_file(
        content,
        &EnvelopeInputV2::Mjksig(second.mjksig.clone()),
        &wrong_policy,
    )
    .unwrap();
    assert!(!rejected.valid);
    assert!(rejected.reason.as_deref().unwrap_or_default().contains("same immutable session policy"));

    let mut wrong_challenge = options.clone();
    let mut context_with_wrong_challenge = participant_context.clone();
    context_with_wrong_challenge.challenge_id = "a-different-challenge".into();
    wrong_challenge.expected_session_contexts.insert(participant_signer_id, context_with_wrong_challenge);
    let rejected = MajikSignatureSessionV2::verify_file(
        content,
        &EnvelopeInputV2::Mjksig(second.mjksig.clone()),
        &wrong_challenge,
    )
    .unwrap();
    assert!(!rejected.valid);
    assert!(rejected.reason.as_deref().unwrap_or_default().contains("authoritative session, challenge, and policy"));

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
    let verified =
        MajikSignatureSessionV2::verify_file(content, &EnvelopeInputV2::Mjksig(sidecar.clone()), &verify_options)
            .unwrap();

    assert!(verified.valid, "{:?}", verified.reason);
    assert_eq!(verified.tsa_results.len(), 1);
    assert!(verified.tsa_results[0].present);
    assert!(verified.tsa_results[0].valid);
    assert!(verified.tsa_results[0].trusted);

    let wrong_tsa_key = new_key("signroom-v2-untrusted-tsa-authority");
    let wrong_tsa_trust = MajikSignatureEmbedV2::expected_signer_from_key(&wrong_tsa_key, &algorithms).unwrap();
    let mut wrong_tsa_options = verify_options.clone();
    wrong_tsa_options.trusted_tsa_public_keys = Some(wrong_tsa_trust);
    let rejected = MajikSignatureSessionV2::verify_file(
        content,
        &EnvelopeInputV2::Mjksig(sidecar),
        &wrong_tsa_options,
    )
    .unwrap();
    assert!(!rejected.valid);
    assert!(rejected.tsa_results[0].valid);
    assert!(!rejected.tsa_results[0].trusted);
}

#[test]
fn v2_signroom_supports_per_participant_algorithm_profiles_under_an_issuer_policy() {
    let issuer = new_key("signroom-v2-profile-issuer");
    let participant = new_key("signroom-v2-profile-participant");
    let content = b"SignRoom participants may use distinct approved profiles";
    let issuer_context = context("challenge-profile-issuer");
    let participant_context = context("challenge-profile-participant");

    let issuer_algorithms = vec!["classic:ed25519".to_string(), "pq:ml-dsa-87".to_string()];
    let participant_algorithms = vec!["pq:ml-dsa-87".to_string()];
    let issuer_trust = MajikSignatureEmbedV2::expected_signer_from_key(&issuer, &issuer_algorithms).unwrap();
    let participant_trust =
        MajikSignatureEmbedV2::expected_signer_from_key(&participant, &participant_algorithms).unwrap();

    let policy = EnvelopePolicyOptionsV2 {
        signers: EnvelopeSignerRuleV2::Allowlist {
            allowed_signers: vec![issuer_trust.clone(), participant_trust.clone()],
        },
        algorithms: EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms: issuer_algorithms.clone() },
    };

    let first = MajikSignatureSessionV2::sign_file(
        content,
        &issuer,
        &sign_options_with_profile(
            issuer_context.clone(),
            None,
            issuer_algorithms.clone(),
            Some(policy),
            None,
        ),
    )
    .unwrap();

    let second = MajikSignatureSessionV2::sign_file(
        content,
        &participant,
        &sign_options_with_profile(
            participant_context.clone(),
            Some(EnvelopeInputV2::Json(Box::new(first.envelope.clone()))),
            participant_algorithms.clone(),
            None,
            None,
        ),
    )
    .unwrap();

    assert_eq!(second.envelope.signatures.len(), 2);
    assert_eq!(second.envelope.alg, issuer_algorithms);
    let issuer_record =
        second.envelope.signatures.iter().find(|record| record.signer_id == issuer_trust.signer_id).unwrap();
    let participant_record = second
        .envelope
        .signatures
        .iter()
        .find(|record| record.signer_id == participant_trust.signer_id)
        .unwrap();
    assert_eq!(
        issuer_record.signatures.iter().map(|entry| entry.alg.as_str()).collect::<Vec<_>>(),
        vec!["classic:ed25519", "pq:ml-dsa-87"]
    );
    assert_eq!(
        participant_record.signatures.iter().map(|entry| entry.alg.as_str()).collect::<Vec<_>>(),
        vec!["pq:ml-dsa-87"]
    );

    let options = SessionFileVerifyOptionsV2 {
        expected_session_contexts: HashMap::from([
            (issuer_trust.signer_id.clone(), issuer_context),
            (participant_trust.signer_id.clone(), participant_context),
        ]),
        expected_signer_public_keys: HashMap::from([
            (issuer_trust.signer_id.clone(), issuer_trust),
            (participant_trust.signer_id.clone(), participant_trust),
        ]),
        ..Default::default()
    };
    let verified =
        MajikSignatureSessionV2::verify_file(content, &EnvelopeInputV2::Mjksig(second.mjksig), &options)
            .unwrap();
    assert!(verified.valid, "{:?}", verified.reason);
    assert_eq!(verified.results.len(), 2);
    assert!(verified.results.iter().all(|result| result.valid));
    assert!(verified.policy_integrity.valid);
}

#[test]
fn v2_signroom_rejects_a_latest_revision_without_its_creator_signature() {
    let issuer = new_key("signroom-v2-unsigned-revision-issuer");
    let participant = new_key("signroom-v2-unsigned-revision-participant");
    let content = b"the latest revision must have an authorizing signature";
    let issuer_context = context("challenge-unsigned-revision-issuer");
    let signed =
        MajikSignatureSessionV2::sign_file(content, &issuer, &sign_options(issuer_context.clone(), None))
            .unwrap();

    let first_version = signed.envelope.file_versions.as_ref().unwrap()[0].clone();
    let previous_hash = MajikSignatureEnvelopeV2::hash_file_version_entry(&first_version, None).unwrap();
    let mut envelope = MajikSignatureEnvelopeV2::from_json(signed.envelope).unwrap();
    envelope = envelope
        .with_file_version(FileVersionV2Input {
            version: 2,
            timestamp: "2026-12-09T04:10:00.000Z".into(),
            content_hash: MajikHash::digest(content, HashAlgorithmId::Sha256).to_json(),
            previous_version_hash: Some(previous_hash.to_json()),
            created_by: Some(participant.fingerprint().to_string()),
            message: Some("An unsigned append must not be accepted".into()),
        })
        .unwrap();

    let algorithms: Vec<String> =
        DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|value| (*value).to_string()).collect();
    let issuer_trust = MajikSignatureEmbedV2::expected_signer_from_key(&issuer, &algorithms).unwrap();
    let options = SessionFileVerifyOptionsV2 {
        expected_session_contexts: HashMap::from([(issuer_trust.signer_id.clone(), issuer_context)]),
        expected_signer_public_keys: HashMap::from([(issuer_trust.signer_id.clone(), issuer_trust)]),
        ..Default::default()
    };
    let rejected = MajikSignatureSessionV2::verify_file(
        content,
        &EnvelopeInputV2::Envelope(Box::new(envelope)),
        &options,
    )
    .unwrap();
    assert!(!rejected.valid);
    assert!(rejected.reason.as_deref().unwrap_or_default().contains("latest v2 FileVersion is not signed"));
}

#[test]
fn v2_signroom_revision_chain_accepts_a_signed_latest_version_and_authoritative_contexts() {
    let issuer = new_key("signroom-v2-revision-issuer");
    let participant = new_key("signroom-v2-revision-participant");
    let original = b"SignRoom revision zero";
    let revised = b"SignRoom revision one with a participant change";
    let issuer_context = context("challenge-revision-issuer");
    let participant_context = context("challenge-revision-participant");

    let first =
        MajikSignatureSessionV2::sign_file(original, &issuer, &sign_options(issuer_context.clone(), None))
            .unwrap();
    let previous_version = first.envelope.file_versions.as_ref().unwrap()[0].clone();
    let revision_hash_algorithm = HashAlgorithmId::Sha3_512;
    let previous_hash =
        MajikSignatureEnvelopeV2::hash_file_version_entry(&previous_version, Some(revision_hash_algorithm))
            .unwrap();
    let file_version = FileVersionV2Input {
        version: 2,
        timestamp: "2026-12-09T04:15:00.000Z".into(),
        content_hash: MajikHash::digest(revised, revision_hash_algorithm).to_json(),
        previous_version_hash: Some(previous_hash.to_json()),
        created_by: Some(participant.fingerprint().to_string()),
        message: Some("Participant updated the source document".into()),
    };

    let mut revised_options = sign_options_with_profile(
        participant_context.clone(),
        Some(EnvelopeInputV2::Json(Box::new(first.envelope.clone()))),
        DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|value| (*value).to_string()).collect(),
        None,
        Some(file_version),
    );
    revised_options.hash_algorithm = Some(revision_hash_algorithm);
    revised_options.timestamp = Some("2026-12-09T04:15:00.000Z".into());
    let second = MajikSignatureSessionV2::sign_file(revised, &participant, &revised_options).unwrap();

    assert_eq!(second.envelope.file_versions.as_ref().unwrap().len(), 2);
    assert!(
        MajikSignatureEnvelopeV2::from_json(second.envelope.clone())
            .unwrap()
            .verify_version_chain_integrity()
            .valid
    );

    let algorithms: Vec<String> =
        DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|value| (*value).to_string()).collect();
    let issuer_trust = MajikSignatureEmbedV2::expected_signer_from_key(&issuer, &algorithms).unwrap();
    let participant_trust =
        MajikSignatureEmbedV2::expected_signer_from_key(&participant, &algorithms).unwrap();
    let options = SessionFileVerifyOptionsV2 {
        expected_session_contexts: HashMap::from([
            (issuer_trust.signer_id.clone(), issuer_context.clone()),
            (participant_trust.signer_id.clone(), participant_context.clone()),
        ]),
        expected_signer_public_keys: HashMap::from([
            (issuer_trust.signer_id.clone(), issuer_trust.clone()),
            (participant_trust.signer_id.clone(), participant_trust.clone()),
        ]),
        ..Default::default()
    };
    let verified = MajikSignatureSessionV2::verify_file(
        revised,
        &EnvelopeInputV2::Mjksig(second.mjksig.clone()),
        &options,
    )
    .unwrap();
    assert!(verified.valid, "{:?}", verified.reason);
    assert!(verified.version_chain_integrity.valid);
    assert_eq!(verified.results.len(), 2);

    // A participant's authoritative challenge must match the context committed
    // by that participant's signature, even when the overall session is correct.
    let mut wrong_contexts = options.clone();
    let unrelated_context = context("unrelated-challenge-revision-participant");
    wrong_contexts.expected_session_contexts.insert(participant_trust.signer_id.clone(), unrelated_context);
    let rejected = MajikSignatureSessionV2::verify_file(
        revised,
        &EnvelopeInputV2::Mjksig(second.mjksig.clone()),
        &wrong_contexts,
    )
    .unwrap();
    assert!(!rejected.valid);
    assert!(rejected.reason.as_deref().unwrap_or_default().contains("authoritative session"));

    // Every participant in one envelope must also resolve to the same session.
    let mut different_session_contexts = options;
    let mut unrelated_session = context("challenge-revision-participant");
    unrelated_session.session_id = "unrelated-signroom-session".into();
    different_session_contexts
        .expected_session_contexts
        .insert(participant_trust.signer_id, unrelated_session);
    let rejected = MajikSignatureSessionV2::verify_file(
        revised,
        &EnvelopeInputV2::Mjksig(second.mjksig),
        &different_session_contexts,
    )
    .unwrap();
    assert!(!rejected.valid);
    assert!(rejected.reason.as_deref().unwrap_or_default().contains("same SignRoom session"));
}

#[test]
fn v2_signroom_rejects_reused_challenge_ids_across_participants() {
    let issuer = new_key("signroom-v2-reused-challenge-issuer");
    let participant = new_key("signroom-v2-reused-challenge-participant");
    let content = b"Each SignRoom participant must use a distinct challenge";
    let issuer_context = context("same-challenge-reused");
    let participant_context = context("same-challenge-reused");

    let first =
        MajikSignatureSessionV2::sign_file(content, &issuer, &sign_options(issuer_context.clone(), None))
            .unwrap();
    let second = MajikSignatureSessionV2::sign_file(
        content,
        &participant,
        &sign_options(participant_context.clone(), Some(EnvelopeInputV2::Json(Box::new(first.envelope)))),
    )
    .unwrap();

    let algorithms: Vec<String> =
        DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|value| (*value).to_string()).collect();
    let issuer_trust = MajikSignatureEmbedV2::expected_signer_from_key(&issuer, &algorithms).unwrap();
    let participant_trust =
        MajikSignatureEmbedV2::expected_signer_from_key(&participant, &algorithms).unwrap();
    let options = SessionFileVerifyOptionsV2 {
        expected_session_contexts: HashMap::from([
            (issuer_trust.signer_id.clone(), issuer_context),
            (participant_trust.signer_id.clone(), participant_context),
        ]),
        expected_signer_public_keys: HashMap::from([
            (issuer_trust.signer_id.clone(), issuer_trust),
            (participant_trust.signer_id.clone(), participant_trust),
        ]),
        ..Default::default()
    };

    let rejected =
        MajikSignatureSessionV2::verify_file(content, &EnvelopeInputV2::Mjksig(second.mjksig), &options)
            .unwrap();
    assert!(!rejected.valid);
    assert!(rejected.results.iter().all(|result| !result.valid));
    assert!(rejected.reason.as_deref().unwrap_or_default().contains("distinct one-time challenge"));
}

#[test]
fn v2_signroom_enforces_required_and_trusted_tsa_policies_for_each_participant() {
    let signer = new_key("signroom-v2-required-tsa-signer");
    let content = b"SignRoom TSA policy must be enforced independently of signature validity";
    let session_context = context("challenge-required-tsa");
    let algorithms: Vec<String> =
        DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|value| (*value).to_string()).collect();
    let signed =
        MajikSignatureSessionV2::sign_file(content, &signer, &sign_options(session_context.clone(), None))
            .unwrap();
    let signer_trust = MajikSignatureEmbedV2::expected_signer_from_key(&signer, &algorithms).unwrap();
    let signer_id = signer_trust.signer_id.clone();

    let base_options = SessionFileVerifyOptionsV2 {
        expected_session_contexts: HashMap::from([(signer_id.clone(), session_context)]),
        expected_signer_public_keys: HashMap::from([(signer_id, signer_trust)]),
        mime_type: Some("text/plain".into()),
        ..Default::default()
    };

    let mut require_tsa = base_options.clone();
    require_tsa.require_tsa = Some(true);
    let missing_tsa = MajikSignatureSessionV2::verify_file(
        content,
        &EnvelopeInputV2::Mjksig(signed.mjksig.clone()),
        &require_tsa,
    )
    .unwrap();
    assert!(!missing_tsa.valid);
    assert_eq!(missing_tsa.tsa_results.len(), 1);
    assert!(!missing_tsa.tsa_results[0].present);
    assert!(!missing_tsa.tsa_results[0].valid);
    assert!(missing_tsa.tsa_results[0]
        .reason
        .as_deref()
        .unwrap_or_default()
        .contains("TSA attestation is required"));

    let mut require_trusted_tsa = base_options;
    require_trusted_tsa.require_trusted_tsa = Some(true);
    let untrusted_missing_tsa = MajikSignatureSessionV2::verify_file(
        content,
        &EnvelopeInputV2::Mjksig(signed.mjksig),
        &require_trusted_tsa,
    )
    .unwrap();
    assert!(!untrusted_missing_tsa.valid);
    assert!(untrusted_missing_tsa.reason.as_deref().unwrap_or_default().contains("trusted TSA public key"));
}
