//! Root-facade parity tests for the TypeScript 2.3.0 version-aware API additions.

mod common;

use common::new_key;
use ciborium::value::Value;
use majik_signature::core::cbor::{decode_cbor, encode_cbor};
use majik_signature::protocol::v1::signature::MajikSignature as V1Record;
use majik_signature::{
    CommitmentVerificationOutput, DigestVerificationOutput, ExpectedSignerInput,
    MajikSignature, MajikSignatureRecordInput, SignatureDigestInput, VerificationOutput,
};

#[test]
fn root_facade_dispatches_commitment_digest_and_key_verification_by_record_version() {
    let key = new_key("root-v230-version-aware-verification");
    let content = b"version-aware root verification preserves both V1 and V2 semantics";

    let v1 = MajikSignature::sign_v1(content, &key, None).unwrap();
    let v2 = MajikSignature::sign(content, &key, None).unwrap();

    let v1_public_keys = V1Record::public_keys_from_majik_key(&key).unwrap();
    let v2_expected_signer = MajikSignature::expected_signer_from_key(&key).unwrap();
    let v1_input = MajikSignatureRecordInput::V1(v1.clone());
    let v2_input = MajikSignatureRecordInput::V2(v2.clone());
    let v1_trust = ExpectedSignerInput::V1(v1_public_keys.clone());
    let v2_trust = ExpectedSignerInput::V2(v2_expected_signer.clone());

    assert_eq!(MajikSignature::get_protocol_version(&v1_input), 1);
    assert_eq!(MajikSignature::get_protocol_version(&v2_input), 2);

    let v1_commitment =
        MajikSignature::verify_commitment(&v1_input, &v1_trust, None).unwrap();
    assert!(matches!(
        v1_commitment,
        CommitmentVerificationOutput::V1(result) if result.base.valid
    ));

    let v2_commitment =
        MajikSignature::verify_commitment(&v2_input, &v2_trust, None).unwrap();
    assert!(matches!(
        v2_commitment,
        CommitmentVerificationOutput::V2(result) if result.valid
    ));

    let v1_digest = SignatureDigestInput::V1(v1.to_json().content_hash);
    let v1_digest_result =
        MajikSignature::verify_digest_versioned(&v1_digest, &v1_input, &v1_trust, None, None).unwrap();
    assert!(matches!(
        v1_digest_result,
        DigestVerificationOutput::V1(result) if result.base.valid && result.commitment_only
    ));

    let v2_digest_value = v2.content_hash().unwrap();
    let legacy_v2_digest_result =
        MajikSignature::verify_digest(&v2_digest_value, &v2, &v2_expected_signer, None).unwrap();
    assert!(legacy_v2_digest_result.valid, "{:?}", legacy_v2_digest_result.reason);

    let v2_digest = SignatureDigestInput::V2(v2_digest_value);
    let v2_digest_result =
        MajikSignature::verify_digest_versioned(&v2_digest, &v2_input, &v2_trust, None, None).unwrap();
    assert!(matches!(
        v2_digest_result,
        DigestVerificationOutput::V2(result)
            if result.verification.valid && result.commitment_only
    ));

    let v1_key_result = MajikSignature::verify_with_key(content, &v1_input, &key).unwrap();
    assert!(matches!(
        v1_key_result,
        VerificationOutput::V1(result) if result.valid
    ));

    let v2_key_result = MajikSignature::verify_with_key(content, &v2_input, &key).unwrap();
    assert!(matches!(
        v2_key_result,
        VerificationOutput::V2(result) if result.valid
    ));

    assert!(
        MajikSignature::verify_commitment(&v1_input, &v2_trust, None).is_err(),
        "V1 records must not accept V2 trusted signer input"
    );
    assert!(
        MajikSignature::verify_commitment(&v2_input, &v1_trust, None).is_err(),
        "V2 records must not accept V1 trusted signer input"
    );
}

#[test]
fn root_facade_dispatches_base64_json_and_cbor_for_both_versions() {
    let key = new_key("root-v230-version-aware-serialization");
    let content = b"root Base64 JSON and CBOR dispatch must preserve the declared record version";

    let v1 = MajikSignature::sign_v1(content, &key, None).unwrap();
    let v2 = MajikSignature::sign(content, &key, None).unwrap();

    let v1_serialized = v1.serialize().unwrap();
    let v2_serialized = v2.serialize().unwrap();

    let parsed_v1 = MajikSignature::deserialize(&v1_serialized).unwrap();
    let parsed_v2 = MajikSignature::deserialize(&v2_serialized).unwrap();

    assert!(matches!(&parsed_v1, MajikSignatureRecordInput::V1(_)));
    assert!(matches!(&parsed_v2, MajikSignatureRecordInput::V2(_)));

    let v1_cbor = v1.to_cbor().unwrap();
    let v2_cbor = v2.to_cbor().unwrap();
    let parsed_v1_cbor = MajikSignature::from_cbor(&v1_cbor).unwrap();
    let parsed_v2_cbor = MajikSignature::from_cbor(&v2_cbor).unwrap();

    assert!(matches!(&parsed_v1_cbor, MajikSignatureRecordInput::V1(_)));
    assert!(matches!(&parsed_v2_cbor, MajikSignatureRecordInput::V2(_)));

    match parsed_v1 {
        MajikSignatureRecordInput::V1(record) => assert_eq!(record.to_json(), v1.to_json()),
        MajikSignatureRecordInput::V2(_) => panic!("V1 Base64 record was dispatched as V2"),
    }
    match parsed_v2 {
        MajikSignatureRecordInput::V2(record) => assert_eq!(record.to_json(), v2.to_json()),
        MajikSignatureRecordInput::V1(_) => panic!("V2 Base64 record was dispatched as V1"),
    }
    match parsed_v1_cbor {
        MajikSignatureRecordInput::V1(record) => assert_eq!(record.to_json(), v1.to_json()),
        MajikSignatureRecordInput::V2(_) => panic!("V1 CBOR record was dispatched as V2"),
    }
    match parsed_v2_cbor {
        MajikSignatureRecordInput::V2(record) => assert_eq!(record.to_json(), v2.to_json()),
        MajikSignatureRecordInput::V1(_) => panic!("V2 CBOR record was dispatched as V1"),
    }

    assert!(MajikSignature::deserialize("%%%").is_err());
    assert!(MajikSignature::from_cbor(&[]).is_err());
}

#[test]
fn root_cbor_dispatch_rejects_unsupported_and_missing_versions() {
    let unsupported = encode_cbor(&Value::Map(vec![(
        Value::Text("version".into()),
        Value::Integer(3.into()),
    )]))
    .unwrap();
    let error = MajikSignature::from_cbor(&unsupported).unwrap_err();
    assert!(
        error.to_string().contains("Unsupported signature schema version"),
        "unexpected error: {error}"
    );

    let missing_version = encode_cbor(&Value::Map(Vec::new())).unwrap();
    let error = MajikSignature::from_cbor(&missing_version).unwrap_err();
    assert!(
        error.to_string().contains("Signature schema version is required"),
        "unexpected error: {error}"
    );
}

#[test]
fn root_cbor_dispatch_never_retries_a_malformed_v2_record_as_v1() {
    let key = new_key("root-v230-no-cbor-downgrade");
    let legacy = MajikSignature::sign_v1(b"malformed V2 must not be retried as V1", &key, None).unwrap();
    let mut value = decode_cbor(&legacy.to_cbor().unwrap()).unwrap();

    let Value::Map(fields) = &mut value else {
        panic!("signature CBOR root must be a map");
    };
    let version = fields
        .iter_mut()
        .find_map(|(key, value)| match key {
            Value::Text(name) if name == "version" => Some(value),
            _ => None,
        })
        .expect("signature schema version");
    *version = Value::Integer(2.into());

    let malformed_v2 = encode_cbor(&value).unwrap();
    let error = MajikSignature::from_cbor(&malformed_v2).unwrap_err();
    assert!(
        error.to_string().contains("V2") || error.to_string().contains("version"),
        "malformed V2 data must fail through the V2 decoder: {error}"
    );
}
