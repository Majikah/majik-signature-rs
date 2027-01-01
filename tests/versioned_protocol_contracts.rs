use std::io::Cursor;

use majik_key::{MajikKey, MajikKeyCreateOptions};
use majik_signature::core::hash::streaming::StreamingHashOptions;
use majik_signature::core::implementations::{
    ProtocolVersion, VersionedEnvelopeContract, VersionedSignatureRecordContract,
};
use majik_signature::protocol::v1::envelope::MajikSignatureEnvelope as V1Envelope;
use majik_signature::protocol::v1::signature::MajikSignature as V1Record;
use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2 as V2Envelope;
use majik_signature::protocol::v2::signature::MajikSignatureRecordV2 as V2Record;
use majik_signature::protocol::v3::envelope::MajikSignatureEnvelopeV3 as V3Envelope;
use majik_signature::protocol::v3::handler::MajikSignatureV3;
use majik_signature::protocol::v3::signature::MajikSignatureRecordV3 as V3Record;
use majik_signature::protocol::v3::types::{
    EnvelopeAlgorithmRuleV3, EnvelopePolicyV3, EnvelopeSignerRuleV3, SignOptionsV3,
};
use majik_signature::protocol::{ProtocolHandler, ProtocolSignStreamInput, ProtocolVerifyStreamInput};
use majik_signature::HashAlgorithmId;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSPHRASE: &str = "VersionedProtocolContractPassphrase123!";
const CONTENT: &[u8] = b"All logical signature protocol versions satisfy common structural contracts.";

fn key() -> MajikKey {
    MajikKey::create(
        MNEMONIC,
        PASSPHRASE,
        Some("Versioned protocol contract tests"),
        &MajikKeyCreateOptions::default(),
    )
    .unwrap()
}

fn assert_record<T: VersionedSignatureRecordContract>(record: &T, version: ProtocolVersion, signer: &str) {
    assert_eq!(record.protocol_version(), version);
    assert_eq!(record.signer_id(), signer);
    assert!(!record.algorithms().is_empty());
}

fn assert_envelope<T: VersionedEnvelopeContract>(envelope: &T, version: ProtocolVersion) {
    assert_eq!(envelope.protocol_version(), version);
    assert_eq!(envelope.signature_count(), 1);
    assert!(!envelope.algorithms().is_empty());
}

#[test]
fn v1_v2_v3_records_and_envelopes_share_common_contracts() {
    let key = key();

    let v1 = V1Record::sign(CONTENT, &key, None).unwrap();
    let v1_envelope = V1Envelope::empty().with_signature(v1.to_json()).unwrap();
    assert_record(&v1, ProtocolVersion::V1, &key.fingerprint().to_string());
    assert_envelope(&v1_envelope, ProtocolVersion::V1);

    let v2 = V2Record::sign(CONTENT, &key, None).unwrap();
    let v2_envelope = V2Envelope::empty().with_signature(&v2).unwrap();
    assert_record(&v2, ProtocolVersion::V2, &key.fingerprint().to_string());
    assert_envelope(&v2_envelope, ProtocolVersion::V2);

    let policy = EnvelopePolicyV3 {
        version: 3,
        issuer_signer_id: key.fingerprint().to_string(),
        issuer_algorithms: vec!["classic:ed25519".into()],
        signers: EnvelopeSignerRuleV3::Open,
        algorithms: EnvelopeAlgorithmRuleV3::Issuer,
        required_signers: None,
        quorum: None,
    };
    let empty = V3Envelope::empty(policy).unwrap();
    let options = SignOptionsV3 {
        algorithms: Some(vec!["classic:ed25519".into()]),
        hash_algorithm: Some(HashAlgorithmId::Sha256),
        content_type: Some("text/plain".into()),
        timestamp: Some("2027-01-02T00:00:00.000Z".into()),
        valid_until: None,
        policy_hash: empty.create_policy_hash(HashAlgorithmId::Sha256).unwrap(),
        version_chain_hash: None,
        session_context_hash: None,
        previous_signature_hash: None,
    };
    let v3 = V3Record::sign(CONTENT, &key, &options).unwrap();
    let v3_envelope = empty.with_signature(&v3).unwrap();
    assert_record(&v3, ProtocolVersion::V3, &key.fingerprint().to_string());
    assert_envelope(&v3_envelope, ProtocolVersion::V3);
}

#[test]
fn generic_v3_protocol_handler_signs_and_verifies_streams() {
    let key = key();
    let algorithms = vec!["classic:ed25519".to_string()];
    let policy = EnvelopePolicyV3 {
        version: 3,
        issuer_signer_id: key.fingerprint().to_string(),
        issuer_algorithms: algorithms.clone(),
        signers: EnvelopeSignerRuleV3::Open,
        algorithms: EnvelopeAlgorithmRuleV3::Issuer,
        required_signers: None,
        quorum: None,
    };
    let empty = V3Envelope::empty(policy).unwrap();
    let options = SignOptionsV3 {
        algorithms: Some(algorithms.clone()),
        hash_algorithm: Some(HashAlgorithmId::Sha256),
        content_type: Some("text/plain".into()),
        timestamp: Some("2027-01-02T00:00:00.000Z".into()),
        valid_until: None,
        policy_hash: empty.create_policy_hash(HashAlgorithmId::Sha256).unwrap(),
        version_chain_hash: None,
        session_context_hash: None,
        previous_signature_hash: None,
    };

    let handler = MajikSignatureV3;
    assert_eq!(<MajikSignatureV3 as ProtocolHandler>::VERSION, ProtocolVersion::V3);
    let mut sign_reader = Cursor::new(CONTENT);
    let mut sign_options = StreamingHashOptions::default();
    let signature = handler
        .sign_stream(ProtocolSignStreamInput {
            reader: &mut sign_reader,
            key: &key,
            options: Some(&options),
            streaming: &mut sign_options,
        })
        .unwrap();

    let trusted = MajikSignatureV3::expected_signer_from_key(&key, &algorithms).unwrap();
    let mut verify_reader = Cursor::new(CONTENT);
    let mut verify_options = StreamingHashOptions::default();
    let result = handler
        .verify_stream(ProtocolVerifyStreamInput {
            reader: &mut verify_reader,
            signature: &signature,
            signer: &trusted,
            now: None,
            streaming: &mut verify_options,
        })
        .unwrap();
    assert!(result.valid, "V3 stream verification failed: {:?}", result.reason);
}
