use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions};
use majik_signature::core::hash::bytes_to_base64;
use majik_signature::protocol::v3::envelope::MajikSignatureEnvelopeV3;
use majik_signature::protocol::v3::session::{
    hash_signroom_context_v3, SignRoomParticipantContextV3, SignRoomSessionV3,
};
use majik_signature::{
    EnvelopeAlgorithmRuleV3, EnvelopePolicyV3, EnvelopeQuorumV3, EnvelopeSignerRuleV3, ExpectedSignerV3,
    HashAlgorithmId, MajikHash, SignOptionsV3, SignerKeyEntryV3, VerifyEnvelopeOptionsV3,
};

const ISSUER_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const COSIGNER_MNEMONIC: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const STAMP: &str = "2027-01-02T00:00:00.000Z";
fn key(mnemonic: &str, label: &str) -> MajikKey {
    MajikKey::create(
        mnemonic,
        "SessionPassphrase123!",
        Some(label),
        &MajikKeyCreateOptions { keys: vec![KeyId::Ed25519], ..Default::default() },
    )
    .unwrap()
}
fn expected(key: &MajikKey) -> ExpectedSignerV3 {
    ExpectedSignerV3 {
        signer_id: key.fingerprint().to_string(),
        keys: vec![SignerKeyEntryV3 {
            id: "classic:ed25519".into(),
            public_key: bytes_to_base64(&key.get_public_key(KeyId::Ed25519).unwrap()),
        }],
    }
}
fn context(
    key: &MajikKey,
    session_id: &str,
    challenge_id: &str,
    challenge: &str,
    policy_hash: &MajikHash,
) -> SignRoomParticipantContextV3 {
    let signer_id = key.fingerprint().to_string();
    let hash = hash_signroom_context_v3(
        session_id,
        &signer_id,
        challenge_id,
        challenge,
        policy_hash,
        HashAlgorithmId::Sha3_512,
    )
    .unwrap();
    SignRoomParticipantContextV3 {
        signer_id,
        session_id: session_id.into(),
        challenge_id: challenge_id.into(),
        challenge: challenge.into(),
        policy_hash: policy_hash.to_json(),
        context_hash: hash.to_json(),
    }
}
fn envelope_policy(issuer: &MajikKey, cosigner: &MajikKey) -> EnvelopePolicyV3 {
    EnvelopePolicyV3 {
        version: 3,
        issuer_signer_id: issuer.fingerprint().to_string(),
        issuer_algorithms: vec!["classic:ed25519".into()],
        signers: EnvelopeSignerRuleV3::Allowlist {
            allowed_signers: vec![expected(issuer), expected(cosigner)],
        },
        algorithms: EnvelopeAlgorithmRuleV3::Issuer,
        required_signers: Some(vec![cosigner.fingerprint().to_string()]),
        quorum: Some(EnvelopeQuorumV3 { minimum_signers: 2 }),
    }
}
fn session(envelope: &MajikSignatureEnvelopeV3, issuer: &MajikKey, cosigner: &MajikKey) -> SignRoomSessionV3 {
    let policy_hash = envelope.create_policy_hash(HashAlgorithmId::Sha3_512).unwrap();
    SignRoomSessionV3 {
        version: 3,
        session_id: "signroom-session-001".into(),
        policy_hash: policy_hash.to_json(),
        participants: vec![
            context(
                issuer,
                "signroom-session-001",
                "challenge-issuer",
                &bytes_to_base64(&[0x11; 32]),
                &policy_hash,
            ),
            context(
                cosigner,
                "signroom-session-001",
                "challenge-cosigner",
                &bytes_to_base64(&[0x22; 32]),
                &policy_hash,
            ),
        ],
    }
}
fn sign_options(policy_hash: MajikHash, previous: Option<MajikHash>) -> SignOptionsV3 {
    SignOptionsV3 {
        algorithms: Some(vec!["classic:ed25519".into()]),
        hash_algorithm: Some(HashAlgorithmId::Sha256),
        content_type: Some("application/octet-stream".into()),
        timestamp: Some(STAMP.into()),
        valid_until: None,
        policy_hash,
        version_chain_hash: None,
        session_context_hash: None,
        previous_signature_hash: previous,
    }
}

#[test]
fn participant_signatures_are_bound_to_unique_session_and_challenge_contexts() {
    let issuer = key(ISSUER_MNEMONIC, "Session issuer");
    let cosigner = key(COSIGNER_MNEMONIC, "Session co-signer");
    let envelope = MajikSignatureEnvelopeV3::empty(envelope_policy(&issuer, &cosigner)).unwrap();
    let contexts = session(&envelope, &issuer, &cosigner);
    let expected_ids = vec![issuer.fingerprint().to_string(), cosigner.fingerprint().to_string()];
    contexts.validate(&expected_ids).unwrap();

    let policy_hash = envelope.create_policy_hash(HashAlgorithmId::Sha3_512).unwrap();
    let content = b"session bound content";
    let issuer_record =
        contexts.sign_participant(content, &issuer, &sign_options(policy_hash.clone(), None)).unwrap();
    contexts.verify_record_context(&issuer_record).unwrap();
    let first = envelope.with_signature(&issuer_record).unwrap();
    let previous = issuer_record.hash_for_chain().unwrap();
    let cosigner_record =
        contexts.sign_participant(content, &cosigner, &sign_options(policy_hash, Some(previous))).unwrap();
    contexts.verify_record_context(&cosigner_record).unwrap();
    let signed = first.with_signature(&cosigner_record).unwrap();

    assert_eq!(signed.signature_count(), 2);
    let verified = signed
        .verify(&VerifyEnvelopeOptionsV3 {
            content: Some(content.to_vec()),
            expected_signers: vec![expected(&issuer), expected(&cosigner)],
            require_trusted_signers: Some(true),
            ..Default::default()
        })
        .unwrap();
    assert!(verified.valid);
    assert!(verified.cryptographically_valid);
}

#[test]
fn reused_challenges_missing_participants_and_session_substitution_are_rejected() {
    let issuer = key(ISSUER_MNEMONIC, "Session issuer");
    let cosigner = key(COSIGNER_MNEMONIC, "Session co-signer");
    let envelope = MajikSignatureEnvelopeV3::empty(envelope_policy(&issuer, &cosigner)).unwrap();
    let mut contexts = session(&envelope, &issuer, &cosigner);
    let expected_ids = vec![issuer.fingerprint().to_string(), cosigner.fingerprint().to_string()];

    let mut reused = contexts.clone();
    reused.participants[1].challenge = reused.participants[0].challenge.clone();
    reused.participants[1].context_hash = reused.participants[0].context_hash.clone();
    assert!(reused.validate(&expected_ids).is_err());

    let mut missing = contexts.clone();
    missing.participants.pop();
    assert!(missing.validate(&expected_ids).is_err());

    contexts.participants[1].session_id = "different-session".into();
    assert!(contexts.validate(&expected_ids).is_err());
}

#[test]
fn substituted_policy_hash_and_signer_context_are_rejected() {
    let issuer = key(ISSUER_MNEMONIC, "Session issuer");
    let cosigner = key(COSIGNER_MNEMONIC, "Session co-signer");
    let envelope = MajikSignatureEnvelopeV3::empty(envelope_policy(&issuer, &cosigner)).unwrap();
    let contexts = session(&envelope, &issuer, &cosigner);
    let mut bad_options =
        sign_options(MajikHash::digest(b"substituted policy", HashAlgorithmId::Sha3_512), None);
    bad_options.timestamp = Some(STAMP.into());
    assert!(contexts.sign_participant(b"session", &issuer, &bad_options).is_err());

    let policy_hash = envelope.create_policy_hash(HashAlgorithmId::Sha3_512).unwrap();
    let record = contexts.sign_participant(b"session", &issuer, &sign_options(policy_hash, None)).unwrap();
    let mut substituted = contexts.clone();
    substituted.participants[0].challenge_id = "different-challenge".into();
    assert!(substituted.verify_record_context(&record).is_err());
}
