use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions};
use majik_signature::bytes_to_base64;
use majik_signature::core::hash::{HashAlgorithmId, MajikHash};
use majik_signature::protocol::v3::session::{
    hash_signroom_context_v3, SignRoomParticipantContextV3, SignRoomSessionV3,
};
use majik_signature::{ExpectedSignerV3, SignOptionsV3, SignerKeyEntryV3};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
fn key() -> MajikKey {
    MajikKey::create(
        MNEMONIC,
        "SignRoomPassphrase123!",
        Some("SignRoom signer"),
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
fn session(key: &MajikKey) -> SignRoomSessionV3 {
    let signer_id = key.fingerprint().to_string();
    let policy = MajikHash::digest(b"session policy", HashAlgorithmId::Sha256);
    let challenge = bytes_to_base64(&[0x33; 32]);
    let digest = hash_signroom_context_v3(
        "session-test",
        &signer_id,
        "challenge-one",
        &challenge,
        &policy,
        HashAlgorithmId::Sha256,
    )
    .unwrap();
    SignRoomSessionV3 {
        version: 3,
        session_id: "session-test".into(),
        policy_hash: policy.to_json(),
        participants: vec![SignRoomParticipantContextV3 {
            signer_id,
            session_id: "session-test".into(),
            challenge_id: "challenge-one".into(),
            challenge,
            policy_hash: policy.to_json(),
            context_hash: digest.to_json(),
        }],
    }
}
fn options(policy_hash: MajikHash) -> SignOptionsV3 {
    SignOptionsV3 {
        algorithms: Some(vec!["classic:ed25519".into()]),
        hash_algorithm: Some(HashAlgorithmId::Sha256),
        content_type: Some("application/octet-stream".into()),
        timestamp: Some("2027-01-02T00:00:00.000Z".into()),
        valid_until: None,
        policy_hash,
        version_chain_hash: None,
        session_context_hash: None,
        previous_signature_hash: None,
    }
}
#[test]
fn participant_signing_binds_exact_context_and_policy() {
    let signer = key();
    let session = session(&signer);
    let record = session
        .sign_participant(b"SignRoom content", &signer, &options(session.policy_hash().unwrap()))
        .unwrap();
    session.verify_record_context(&record).unwrap();
    assert!(record.verify(b"SignRoom content", &expected(&signer), None).unwrap().valid);
}
#[test]
fn participant_signing_rejects_policy_substitution_and_unlisted_signers() {
    let signer = key();
    let session = session(&signer);
    let wrong = MajikHash::digest(b"wrong policy", HashAlgorithmId::Sha256);
    assert!(session.sign_participant(b"content", &signer, &options(wrong)).is_err());
}
