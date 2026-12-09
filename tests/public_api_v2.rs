//! Compile-time and runtime smoke tests for the crate-root V2-first API.

mod common;

use common::new_key;
use majik_signature::{
    ExpectedSignerInput, MajikSignature, MajikSignatureRecordInput, VerificationOutput,
};

#[test]
fn crate_root_majik_signature_defaults_to_v2_and_verifies_by_declared_version() {
    assert_eq!(MajikSignature::CURRENT_PROTOCOL_VERSION, 2);

    let key = new_key("root-v2-api");
    let content = b"crate-root V2 public API";
    let signature = MajikSignature::sign(content, &key, None).unwrap();
    assert_eq!(signature.to_json().version, 2);

    let trusted = MajikSignature::expected_signer_from_key(&key).unwrap();
    let record = MajikSignatureRecordInput::V2(signature);
    let signer = ExpectedSignerInput::V2(trusted);
    match MajikSignature::verify(content, &record, &signer, None).unwrap() {
        VerificationOutput::V2(result) => assert!(result.valid, "{:?}", result.reason),
        VerificationOutput::V1(_) => panic!("V2 record was dispatched to the V1 verifier"),
    }
}

#[test]
fn crate_root_facade_rejects_cross_version_trust_inputs() {
    let key = new_key("root-v2-no-downgrade");
    let signature = MajikSignature::sign(b"version dispatch", &key, None).unwrap();
    let record = MajikSignatureRecordInput::V2(signature);
    let v1_trust = ExpectedSignerInput::V1(
        majik_signature::protocol::v1::signature::MajikSignature::public_keys_from_majik_key(&key)
            .unwrap(),
    );
    assert!(MajikSignature::verify(b"version dispatch", &record, &v1_trust, None).is_err());
}
