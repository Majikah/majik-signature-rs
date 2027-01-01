use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions};
use majik_signature::bytes_to_base64;
use majik_signature::protocol::v3::envelope::MajikSignatureEnvelopeV3;
use majik_signature::{
    EnvelopeAlgorithmRuleV3, EnvelopePolicyV3, EnvelopeQuorumV3, EnvelopeSignerRuleV3, ExpectedSignerV3,
    HashAlgorithmId, MajikHash, MajikSignatureRecordV3, SignOptionsV3, SignerKeyEntryV3,
};

const ISSUER_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const CO_SIGNER_MNEMONIC: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";

fn account(mnemonic: &str, passphrase: &str, label: &str) -> MajikKey {
    MajikKey::create(
        mnemonic,
        passphrase,
        Some(label),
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

fn envelope_policy(issuer: &MajikKey, co_signer: &MajikKey) -> EnvelopePolicyV3 {
    EnvelopePolicyV3 {
        version: 3,
        issuer_signer_id: issuer.fingerprint().to_string(),
        issuer_algorithms: vec!["classic:ed25519".into()],
        signers: EnvelopeSignerRuleV3::Allowlist {
            allowed_signers: vec![expected_signer(issuer), expected_signer(co_signer)],
        },
        algorithms: EnvelopeAlgorithmRuleV3::Issuer,
        required_signers: Some(vec![co_signer.fingerprint().to_string()]),
        quorum: Some(EnvelopeQuorumV3 { minimum_signers: 2 }),
    }
}

fn sign_options(policy_hash: MajikHash, previous: Option<MajikHash>) -> SignOptionsV3 {
    SignOptionsV3 {
        algorithms: Some(vec!["classic:ed25519".into()]),
        hash_algorithm: Some(HashAlgorithmId::Sha256),
        content_type: Some("application/octet-stream".into()),
        timestamp: Some("2027-01-02T00:00:00.000Z".into()),
        valid_until: None,
        policy_hash,
        version_chain_hash: None,
        session_context_hash: None,
        previous_signature_hash: previous,
    }
}

#[test]
fn empty_envelope_requires_issuer_first_and_shares_one_policy_hash() {
    let issuer = account(ISSUER_MNEMONIC, "EnvelopeIssuerPassphrase123!", "V3 envelope issuer");
    let co_signer = account(CO_SIGNER_MNEMONIC, "EnvelopeCoSignerPassphrase456!", "V3 envelope co-signer");
    let envelope = MajikSignatureEnvelopeV3::empty(envelope_policy(&issuer, &co_signer)).unwrap();
    assert!(!envelope.has_authenticated_signing_order());
    let policy_hash = envelope.create_policy_hash(HashAlgorithmId::Sha256).unwrap();

    let issuer_record = MajikSignatureRecordV3::sign(
        b"V3 envelope content",
        &issuer,
        &sign_options(policy_hash.clone(), None),
    )
    .unwrap();
    let envelope = envelope.with_signature(&issuer_record).unwrap();

    assert_eq!(envelope.version(), 3);
    assert_eq!(envelope.signature_count(), 1);
    assert_eq!(envelope.signatures()[0].signer_id(), issuer.fingerprint().to_string());
    assert!(envelope.verify_policy_integrity().valid);
    assert!(envelope.has_authenticated_signing_order());
}

#[test]
fn co_signing_requires_the_immediate_predecessor_hash() {
    let issuer = account(ISSUER_MNEMONIC, "EnvelopeIssuerPassphrase123!", "V3 envelope issuer");
    let co_signer = account(CO_SIGNER_MNEMONIC, "EnvelopeCoSignerPassphrase456!", "V3 envelope co-signer");
    let envelope = MajikSignatureEnvelopeV3::empty(envelope_policy(&issuer, &co_signer)).unwrap();
    let policy_hash = envelope.create_policy_hash(HashAlgorithmId::Sha256).unwrap();
    let content = b"V3 envelope chained content";

    let issuer_record =
        MajikSignatureRecordV3::sign(content, &issuer, &sign_options(policy_hash.clone(), None)).unwrap();
    let first_envelope = envelope.with_signature(&issuer_record).unwrap();

    let previous_hash = issuer_record.hash_for_chain().unwrap();
    let co_signer_record =
        MajikSignatureRecordV3::sign(content, &co_signer, &sign_options(policy_hash, Some(previous_hash)))
            .unwrap();
    let chained = first_envelope.with_signature(&co_signer_record).unwrap();

    assert_eq!(chained.signature_count(), 2);
    assert!(chained.has_authenticated_signing_order());
    assert!(chained.verify_policy_integrity().valid);
}

#[test]
fn stale_missing_or_wrong_predecessor_hashes_are_rejected() {
    let issuer = account(ISSUER_MNEMONIC, "EnvelopeIssuerPassphrase123!", "V3 envelope issuer");
    let co_signer = account(CO_SIGNER_MNEMONIC, "EnvelopeCoSignerPassphrase456!", "V3 envelope co-signer");
    let envelope = MajikSignatureEnvelopeV3::empty(envelope_policy(&issuer, &co_signer)).unwrap();
    let policy_hash = envelope.create_policy_hash(HashAlgorithmId::Sha256).unwrap();
    let content = b"V3 envelope stale append";

    let issuer_record =
        MajikSignatureRecordV3::sign(content, &issuer, &sign_options(policy_hash.clone(), None)).unwrap();
    let first = envelope.with_signature(&issuer_record).unwrap();

    let missing =
        MajikSignatureRecordV3::sign(content, &co_signer, &sign_options(policy_hash.clone(), None)).unwrap();
    assert!(first.with_signature(&missing).is_err());

    let wrong_hash = MajikHash::digest(b"stale envelope head", HashAlgorithmId::Sha256);
    let stale =
        MajikSignatureRecordV3::sign(content, &co_signer, &sign_options(policy_hash, Some(wrong_hash)))
            .unwrap();
    assert!(first.with_signature(&stale).is_err());
}

#[test]
fn duplicate_signers_and_non_issuer_first_records_are_rejected() {
    let issuer = account(ISSUER_MNEMONIC, "EnvelopeIssuerPassphrase123!", "V3 envelope issuer");
    let co_signer = account(CO_SIGNER_MNEMONIC, "EnvelopeCoSignerPassphrase456!", "V3 envelope co-signer");
    let envelope = MajikSignatureEnvelopeV3::empty(envelope_policy(&issuer, &co_signer)).unwrap();
    let policy_hash = envelope.create_policy_hash(HashAlgorithmId::Sha256).unwrap();

    let co_signer_first = MajikSignatureRecordV3::sign(
        b"V3 issuer-first rule",
        &co_signer,
        &sign_options(policy_hash.clone(), None),
    )
    .unwrap();
    assert!(envelope.with_signature(&co_signer_first).is_err());

    let issuer_record =
        MajikSignatureRecordV3::sign(b"V3 issuer-first rule", &issuer, &sign_options(policy_hash, None))
            .unwrap();
    let first = envelope.with_signature(&issuer_record).unwrap();
    assert!(first.with_signature(&issuer_record).is_err());
}

#[test]
fn envelope_round_trip_revalidates_aggregate_algorithms_and_policy() {
    let issuer = account(ISSUER_MNEMONIC, "EnvelopeIssuerPassphrase123!", "V3 envelope issuer");
    let co_signer = account(CO_SIGNER_MNEMONIC, "EnvelopeCoSignerPassphrase456!", "V3 envelope co-signer");
    let envelope = MajikSignatureEnvelopeV3::empty(envelope_policy(&issuer, &co_signer)).unwrap();
    let policy_hash = envelope.create_policy_hash(HashAlgorithmId::Sha256).unwrap();

    let issuer_record =
        MajikSignatureRecordV3::sign(b"V3 envelope serialization", &issuer, &sign_options(policy_hash, None))
            .unwrap();
    let signed = envelope.with_signature(&issuer_record).unwrap();
    let json = signed.to_json();
    assert_eq!(json.alg, vec!["classic:ed25519"]);
    let parsed = MajikSignatureEnvelopeV3::from_json(json).unwrap();
    assert_eq!(parsed.signature_count(), 1);
    assert!(parsed.verify_policy_integrity().valid);

    let mut malformed = parsed.to_json();
    malformed.alg.clear();
    assert!(MajikSignatureEnvelopeV3::from_json(malformed).is_err());
}
