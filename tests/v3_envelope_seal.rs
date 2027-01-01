use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions};
use majik_signature::bytes_to_base64;
use majik_signature::protocol::v3::envelope::MajikSignatureEnvelopeV3;
use majik_signature::{
    EnvelopeAlgorithmRuleV3, EnvelopePolicyV3, EnvelopeQuorumV3, EnvelopeSignerRuleV3, ExpectedSignerV3,
    HashAlgorithmId, MajikHash, MajikSignatureRecordV3, SealOptionsV3, SignOptionsV3, SignerKeyEntryV3,
};

const ISSUER_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const STRANGER_MNEMONIC: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";

fn account(mnemonic: &str, passphrase: &str) -> MajikKey {
    MajikKey::create(
        mnemonic,
        passphrase,
        Some("V3 seal regression fixture"),
        &MajikKeyCreateOptions { keys: vec![KeyId::Ed25519], ..Default::default() },
    )
    .unwrap()
}

fn expected_signer(account: &MajikKey) -> ExpectedSignerV3 {
    let public_key = account.get_public_key(KeyId::Ed25519).unwrap();
    ExpectedSignerV3 {
        signer_id: account.fingerprint().to_string(),
        keys: vec![SignerKeyEntryV3 {
            id: "classic:ed25519".into(),
            public_key: bytes_to_base64(&public_key),
        }],
    }
}

fn policy(issuer: &MajikKey) -> EnvelopePolicyV3 {
    EnvelopePolicyV3 {
        version: 3,
        issuer_signer_id: issuer.fingerprint().to_string(),
        issuer_algorithms: vec!["classic:ed25519".into()],
        signers: EnvelopeSignerRuleV3::Allowlist { allowed_signers: vec![expected_signer(issuer)] },
        algorithms: EnvelopeAlgorithmRuleV3::Issuer,
        required_signers: None,
        quorum: Some(EnvelopeQuorumV3 { minimum_signers: 1 }),
    }
}

fn sign_options(policy_hash: MajikHash) -> SignOptionsV3 {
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
fn sealing_commits_to_policy_and_ordered_records_and_requires_participant_key() {
    let issuer = account(ISSUER_MNEMONIC, "SealIssuerPassphrase123!");
    let envelope = MajikSignatureEnvelopeV3::empty(policy(&issuer)).unwrap();
    let policy_hash = envelope.create_policy_hash(HashAlgorithmId::Sha256).unwrap();
    let record =
        MajikSignatureRecordV3::sign(b"content to seal", &issuer, &sign_options(policy_hash)).unwrap();
    let signed = envelope.with_signature(&record).unwrap();

    let sealed = signed
        .with_seal(
            &issuer,
            &SealOptionsV3 {
                timestamp: Some("2027-01-02T00:00:00.000Z".into()),
                hash_algorithm: Some(HashAlgorithmId::Sha3_512),
                ..Default::default()
            },
        )
        .unwrap();

    assert!(sealed.is_sealed());
    assert_eq!(sealed.signature_count(), 1);
    let untrusted_result = sealed.verify_seal(None);
    assert!(untrusted_result.valid);
    assert!(untrusted_result.cryptographically_valid);
    assert!(!untrusted_result.trusted);

    let trusted_result = sealed.verify_seal(Some(&expected_signer(&issuer)));
    assert!(trusted_result.valid);
    assert!(trusted_result.cryptographically_valid);
    assert!(trusted_result.trusted);
    let stranger = account(STRANGER_MNEMONIC, "WrongSealerPassphrase123!");
    assert!(signed.with_seal(&stranger, &SealOptionsV3::default()).is_err());
    assert!(sealed.with_signature(&record).is_err());
}

#[test]
fn seal_verification_separates_signature_validity_from_caller_sealer_trust() {
    let issuer = account(ISSUER_MNEMONIC, "SealIssuerPassphrase123!");
    let stranger = account(STRANGER_MNEMONIC, "SealStrangerPassphrase123!");
    let envelope = MajikSignatureEnvelopeV3::empty(policy(&issuer)).unwrap();
    let policy_hash = envelope.create_policy_hash(HashAlgorithmId::Sha256).unwrap();
    let record =
        MajikSignatureRecordV3::sign(b"content to seal", &issuer, &sign_options(policy_hash)).unwrap();
    let sealed = envelope
        .with_signature(&record)
        .unwrap()
        .with_seal(
            &issuer,
            &SealOptionsV3 {
                timestamp: Some("2027-01-02T00:00:00.000Z".into()),
                hash_algorithm: None,
                ..Default::default()
            },
        )
        .unwrap();

    let result = sealed.verify_seal(Some(&expected_signer(&stranger)));
    assert!(!result.valid);
    assert!(result.cryptographically_valid);
    assert!(!result.trusted);
}

#[test]
fn changed_envelope_snapshot_invalidates_the_seal() {
    let issuer = account(ISSUER_MNEMONIC, "SealIssuerPassphrase123!");
    let envelope = MajikSignatureEnvelopeV3::empty(policy(&issuer)).unwrap();
    let policy_hash = envelope.create_policy_hash(HashAlgorithmId::Sha256).unwrap();
    let record =
        MajikSignatureRecordV3::sign(b"content to seal", &issuer, &sign_options(policy_hash)).unwrap();
    let sealed = envelope
        .with_signature(&record)
        .unwrap()
        .with_seal(
            &issuer,
            &SealOptionsV3 {
                timestamp: Some("2027-01-02T00:00:00.000Z".into()),
                hash_algorithm: None,
                ..Default::default()
            },
        )
        .unwrap();

    let mut tampered = sealed.to_json();
    tampered.signatures[0].timestamp = "2027-01-02T00:00:01.000Z".into();
    let parsed = MajikSignatureEnvelopeV3::from_json(tampered).unwrap();
    let result = parsed.verify_seal(Some(&expected_signer(&issuer)));
    assert!(!result.valid);
    assert!(!result.cryptographically_valid);
}

#[test]
fn seal_payload_rejects_noncanonical_timestamp() {
    let hash = MajikHash::digest(b"snapshot", HashAlgorithmId::Sha3_512);
    assert!(majik_signature::build_envelope_seal_payload_v3(
        &hash,
        "2027-01-02T00:00:00Z",
        &bytes_to_base64(&[0x55; 32]),
        &hash,
    )
    .is_err());
}

#[test]
fn seal_algorithm_lifecycle_policy_must_allow_signing() {
    use majik_signature::core::algorithm_policy::{
        SignatureAlgorithmLifecycleStatus, SignatureAlgorithmPolicyProvider, SignatureAlgorithmPolicyRequest,
        SignatureAlgorithmPolicyResolution,
    };
    use majik_signature::core::errors::MajikSignatureResult;
    use std::sync::Arc;

    #[derive(Debug)]
    struct LifecyclePolicy(SignatureAlgorithmLifecycleStatus);

    impl SignatureAlgorithmPolicyProvider for LifecyclePolicy {
        fn resolve_algorithm(
            &self,
            request: &SignatureAlgorithmPolicyRequest,
        ) -> MajikSignatureResult<Option<SignatureAlgorithmPolicyResolution>> {
            Ok(Some(SignatureAlgorithmPolicyResolution {
                algorithm: request.algorithm.clone(),
                status: self.0,
                source_id: Some("seal-algorithm-policy".into()),
                reason: None,
            }))
        }
    }

    let issuer = account(ISSUER_MNEMONIC, "SealPolicyIssuerPassphrase123!");
    let envelope = MajikSignatureEnvelopeV3::empty(policy(&issuer)).unwrap();
    let policy_hash = envelope.create_policy_hash(HashAlgorithmId::Sha256).unwrap();
    let record =
        MajikSignatureRecordV3::sign(b"algorithm lifecycle seal", &issuer, &sign_options(policy_hash))
            .unwrap();
    let signed = envelope.with_signature(&record).unwrap();

    let disabled = signed.with_seal(
        &issuer,
        &SealOptionsV3 {
            timestamp: Some("2027-01-02T00:00:00.000Z".into()),
            algorithm_policy_provider: Some(Arc::new(LifecyclePolicy(
                SignatureAlgorithmLifecycleStatus::Disabled,
            ))),
            ..Default::default()
        },
    );
    assert!(disabled.is_err());

    let verify_only = signed.with_seal(
        &issuer,
        &SealOptionsV3 {
            timestamp: Some("2027-01-02T00:00:00.000Z".into()),
            algorithm_policy_provider: Some(Arc::new(LifecyclePolicy(
                SignatureAlgorithmLifecycleStatus::VerifyOnly,
            ))),
            ..Default::default()
        },
    );
    assert!(verify_only.is_err());

    let active = signed
        .with_seal(
            &issuer,
            &SealOptionsV3 {
                timestamp: Some("2027-01-02T00:00:00.000Z".into()),
                algorithm_policy_provider: Some(Arc::new(LifecyclePolicy(
                    SignatureAlgorithmLifecycleStatus::Active,
                ))),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(active.is_sealed());
    assert!(active.verify_seal(Some(&expected_signer(&issuer))).valid);
}
