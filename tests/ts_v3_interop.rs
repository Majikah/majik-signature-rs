//! Cross-language V3 record/envelope verification against the pinned TypeScript runtime.
use std::fs;
use std::path::PathBuf;

use majik_key::{MajikKey, MajikKeyCreateOptions};
use majik_signature::core::hash::HashAlgorithmId;
use majik_signature::protocol::v3::envelope::MajikSignatureEnvelopeV3;
use majik_signature::protocol::v3::handler::MajikSignatureV3;
use majik_signature::protocol::v3::signature::MajikSignatureRecordV3;
use majik_signature::protocol::v3::types::{
    EnvelopeAlgorithmRuleV3, EnvelopePolicyV3, EnvelopeSignerRuleV3, ExpectedSignerV3, MajikSignatureV3JSON,
    SignOptionsV3, VerifyEnvelopeOptionsV3,
};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSPHRASE: &str = "MajikSignatureTypeScriptInteropPassphrase123!";
const CONTENT: &[u8] = b"Majik Signature TypeScript 3.0.1 V3 cross-language fixture.";
const TIMESTAMP: &str = "2027-01-02T00:00:00.000Z";

fn fixture_dir() -> PathBuf {
    PathBuf::from(std::env::var("MAJIK_TS_V3_INTEROP_DIR").expect("MAJIK_TS_V3_INTEROP_DIR is required"))
}

#[test]
#[ignore = "run by the pinned TypeScript 3.0.1 interoperability workflow"]
fn verifies_typescript_v3_fixtures_and_emits_rust_v3_fixtures() {
    let dir = fixture_dir();
    fs::create_dir_all(&dir).unwrap();
    assert_eq!(fs::read(dir.join("content.bin")).unwrap(), CONTENT);

    let record_json: MajikSignatureV3JSON =
        serde_json::from_slice(&fs::read(dir.join("typescript-record.json")).unwrap()).unwrap();
    let expected: ExpectedSignerV3 =
        serde_json::from_slice(&fs::read(dir.join("typescript-expected-signer.json")).unwrap()).unwrap();
    let key = MajikKey::create(
        MNEMONIC,
        PASSPHRASE,
        Some("Majik Signature 3.0.1 cross-language fixture"),
        &MajikKeyCreateOptions::default(),
    )
    .unwrap();
    assert_eq!(expected.signer_id, key.fingerprint().to_string());

    let record = MajikSignatureRecordV3::from_json(record_json).unwrap();
    assert!(record.verify(CONTENT, &expected, None).unwrap().valid);
    assert_eq!(record.to_cbor_bytes().unwrap(), fs::read(dir.join("typescript-record.cbor")).unwrap());

    let transport = fs::read(dir.join("typescript-envelope.mjksig")).unwrap();
    let envelope = MajikSignatureEnvelopeV3::from_mjksig_bytes(&transport).unwrap();
    assert_eq!(envelope.to_cbor_bytes().unwrap(), fs::read(dir.join("typescript-envelope.cbor")).unwrap());
    let result = MajikSignatureV3::verify_envelope(
        &envelope,
        &VerifyEnvelopeOptionsV3 {
            content: Some(CONTENT.to_vec()),
            expected_signers: vec![expected.clone()],
            require_trusted_signers: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(result.valid && result.content_verified);
    assert!(!record.verify(b"tampered", &expected, None).unwrap().valid);

    let policy = EnvelopePolicyV3 {
        version: 3,
        issuer_signer_id: key.fingerprint().to_string(),
        issuer_algorithms: vec!["classic:ed25519".into(), "pq:ml-dsa-87".into()],
        signers: EnvelopeSignerRuleV3::Open,
        algorithms: EnvelopeAlgorithmRuleV3::Issuer,
        required_signers: None,
        quorum: None,
    };
    let empty = MajikSignatureEnvelopeV3::empty(policy).unwrap();
    let record = MajikSignatureRecordV3::sign(
        CONTENT,
        &key,
        &SignOptionsV3 {
            algorithms: Some(vec!["classic:ed25519".into(), "pq:ml-dsa-87".into()]),
            hash_algorithm: Some(HashAlgorithmId::Sha256),
            content_type: Some("text/plain".into()),
            timestamp: Some(TIMESTAMP.into()),
            valid_until: None,
            policy_hash: empty.create_policy_hash(HashAlgorithmId::Sha256).unwrap(),
            version_chain_hash: None,
            session_context_hash: None,
            previous_signature_hash: None,
        },
    )
    .unwrap();
    let envelope = empty.with_signature(&record).unwrap();
    let signer = MajikSignatureV3::expected_signer_from_key(
        &key,
        &["classic:ed25519".to_string(), "pq:ml-dsa-87".to_string()],
    )
    .unwrap();

    fs::write(dir.join("rust-record.cbor"), record.to_cbor_bytes().unwrap()).unwrap();
    fs::write(dir.join("rust-envelope.cbor"), envelope.to_cbor_bytes().unwrap()).unwrap();
    fs::write(dir.join("rust-envelope.mjksig"), envelope.to_mjksig_bytes().unwrap()).unwrap();
    fs::write(dir.join("rust-expected-signer.json"), serde_json::to_vec(&signer).unwrap()).unwrap();
    fs::write(dir.join("rust-content.bin"), CONTENT).unwrap();
}
