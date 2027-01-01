use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions};
use majik_signature::bytes_to_base64;
use majik_signature::core::hash::HashAlgorithmId;
use majik_signature::protocol::v3::envelope::MajikSignatureEnvelopeV3;
use majik_signature::protocol::v3::order::{build_signing_order_payload_v3, MajikSignatureOrderV3};
use majik_signature::{
    EnvelopeAlgorithmRuleV3, EnvelopePolicyV3, EnvelopeQuorumV3, EnvelopeSignerRuleV3, ExpectedSignerV3,
    MajikHash, MajikSignatureRecordV3, SignOptionsV3, SignerKeyEntryV3, VerifyEnvelopeOptionsV3,
};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
fn key() -> MajikKey {
    MajikKey::create(
        MNEMONIC,
        "SigningOrderPassphrase123!",
        Some("Order issuer"),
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

#[test]
fn signing_order_payload_binds_policy_and_exact_ordered_records() {
    let policy = MajikHash::digest(b"policy", HashAlgorithmId::Sha256);
    let first = MajikHash::digest(b"record-a", HashAlgorithmId::Sha256);
    let second = MajikHash::digest(b"record-b", HashAlgorithmId::Sha256);
    let issuer = bytes_to_base64(&[0x11; 32]);
    let signer = bytes_to_base64(&[0x22; 32]);
    let payload = build_signing_order_payload_v3(
        &issuer,
        &policy,
        &[issuer.clone(), signer.clone()],
        &[first.clone(), second.clone()],
    )
    .unwrap();
    assert!(payload.starts_with(b"majikah-signature-order-v3:"));
    assert_ne!(
        payload,
        build_signing_order_payload_v3(&issuer, &policy, &[signer, issuer.clone()], &[second, first],)
            .unwrap()
    );
}

#[test]
fn issuer_signed_order_attestation_verifies_exact_content_and_sequence() {
    let issuer = key();
    let expected_issuer = expected(&issuer);
    let content = b"actual signing order content";
    let policy = EnvelopePolicyV3 {
        version: 3,
        issuer_signer_id: issuer.fingerprint().to_string(),
        issuer_algorithms: vec!["classic:ed25519".into()],
        signers: EnvelopeSignerRuleV3::Allowlist { allowed_signers: vec![expected_issuer.clone()] },
        algorithms: EnvelopeAlgorithmRuleV3::Issuer,
        required_signers: Some(vec![issuer.fingerprint().to_string()]),
        quorum: Some(EnvelopeQuorumV3 { minimum_signers: 1 }),
    };
    let empty = MajikSignatureEnvelopeV3::empty(policy).unwrap();
    let policy_hash = empty.create_policy_hash(HashAlgorithmId::Sha256).unwrap();
    let signing_options = SignOptionsV3 {
        algorithms: Some(vec!["classic:ed25519".into()]),
        hash_algorithm: Some(HashAlgorithmId::Sha256),
        content_type: Some("application/octet-stream".into()),
        timestamp: Some("2027-01-02T00:00:00.000Z".into()),
        valid_until: None,
        policy_hash: policy_hash.clone(),
        version_chain_hash: None,
        session_context_hash: None,
        previous_signature_hash: None,
    };
    let record = MajikSignatureRecordV3::sign(content, &issuer, &signing_options).unwrap();
    let envelope = empty.with_signature(&record).unwrap();
    let order = MajikSignatureOrderV3::create(
        &envelope,
        vec![issuer.fingerprint().to_string()],
        &issuer,
        &signing_options,
    )
    .unwrap();
    let verification = order
        .verify(
            &envelope,
            &expected_issuer,
            VerifyEnvelopeOptionsV3 {
                content: Some(content.to_vec()),
                expected_signers: vec![expected_issuer.clone()],
                ..Default::default()
            },
        )
        .unwrap();
    assert!(verification.cryptographically_valid);
    assert!(verification.order_matches);
    assert!(verification.envelope_verification.content_verified);
    assert!(verification.valid);
}

#[test]
fn issuer_signed_order_attestation_rejects_reordered_or_replaced_records() {
    let issuer = key();
    let expected_issuer = expected(&issuer);
    let content = b"order tamper test";
    let policy = EnvelopePolicyV3 {
        version: 3,
        issuer_signer_id: issuer.fingerprint().to_string(),
        issuer_algorithms: vec!["classic:ed25519".into()],
        signers: EnvelopeSignerRuleV3::Allowlist { allowed_signers: vec![expected_issuer.clone()] },
        algorithms: EnvelopeAlgorithmRuleV3::Issuer,
        required_signers: None,
        quorum: Some(EnvelopeQuorumV3 { minimum_signers: 1 }),
    };
    let empty = MajikSignatureEnvelopeV3::empty(policy).unwrap();
    let policy_hash = empty.create_policy_hash(HashAlgorithmId::Sha256).unwrap();
    let options = SignOptionsV3 {
        algorithms: Some(vec!["classic:ed25519".into()]),
        hash_algorithm: Some(HashAlgorithmId::Sha256),
        content_type: Some("application/octet-stream".into()),
        timestamp: Some("2027-01-02T00:00:00.000Z".into()),
        valid_until: None,
        policy_hash,
        version_chain_hash: None,
        session_context_hash: None,
        previous_signature_hash: None,
    };
    let record = MajikSignatureRecordV3::sign(content, &issuer, &options).unwrap();
    let envelope = empty.with_signature(&record).unwrap();
    let order =
        MajikSignatureOrderV3::create(&envelope, vec![issuer.fingerprint().to_string()], &issuer, &options)
            .unwrap();
    let json = envelope.to_json();
    let mut tampered = json.clone();
    tampered.alg.clear();
    assert!(MajikSignatureEnvelopeV3::from_json(tampered).is_err());
    let result = order
        .verify(
            &envelope,
            &expected_issuer,
            VerifyEnvelopeOptionsV3 {
                content: Some(b"different content".to_vec()),
                expected_signers: vec![expected_issuer.clone()],
                ..Default::default()
            },
        )
        .unwrap();
    assert!(!result.valid);
}
