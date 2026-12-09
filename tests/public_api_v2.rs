//! Compile-time and runtime smoke tests for the crate-root V2-first API.

mod common;

use common::new_key;
use majik_signature::{ExpectedSignerInput, MajikSignature, MajikSignatureRecordInput, VerificationOutput};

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
        majik_signature::protocol::v1::signature::MajikSignature::public_keys_from_majik_key(&key).unwrap(),
    );
    assert!(MajikSignature::verify(b"version dispatch", &record, &v1_trust, None).is_err());
}

#[test]
fn versioned_handler_facades_expose_embedded_detached_tsa_and_session_operations() {
    use std::collections::HashMap;

    use majik_signature::core::hash::HashAlgorithmId;
    use majik_signature::core::session_context::MajikSessionSigningContext;
    use majik_signature::protocol::v1::handler::MajikSignatureV1;
    use majik_signature::protocol::v1::signature::MajikSignature as V1Record;
    use majik_signature::protocol::v2::embed::{EnvelopeInputV2, VerifyFileV2Options};
    use majik_signature::protocol::v2::handler::MajikSignatureV2;
    use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
    use majik_signature::protocol::v2::types::{
        MajikTsaRequestV2, SessionFileSignOptionsV2, SessionFileVerifyOptionsV2, SignTsaOptionsV2,
        TsaIdentityV2,
    };
    use majik_signature::protocol::v1::types::TsaDigestScope;

    let key = new_key("versioned-handler-file-api");
    let file = b"versioned handlers expose complete file workflows";
    let v1 = MajikSignatureV1;
    let v1_signed = v1.sign_file(file, &key, None).unwrap();
    let v1_trust = V1Record::public_keys_from_majik_key(&key).unwrap();
    let v1_verified = v1.verify_file(&v1_signed.blob, &v1_trust, None).unwrap();
    assert!(!v1_verified.is_empty());
    assert!(v1_verified.iter().all(|entry| entry.valid));

    let v2 = MajikSignatureV2;
    let v2_trust = v2.expected_signer_from_key(&key).unwrap();
    let verify_options = VerifyFileV2Options {
        expected_signers: Some(vec![v2_trust.clone()]),
        ..VerifyFileV2Options::default()
    };

    let embedded = v2.sign_file(file, &key, None).unwrap();
    let embedded_verified = v2.verify_file(&embedded.blob, Some(&verify_options)).unwrap();
    assert!(embedded_verified.valid, "{:?}", embedded_verified.reason);

    let detached = v2.sign_file_detached(file, &key, None).unwrap();
    let detached_input = EnvelopeInputV2::Mjksig(detached.mjksig.clone());
    let detached_verified =
        v2.verify_file_detached(&detached.blob, &detached_input, Some(&verify_options)).unwrap();
    assert!(detached_verified.valid, "{:?}", detached_verified.reason);

    let tsa_key = new_key("versioned-handler-tsa-api");
    let tsa_trust = v2.expected_signer_from_key(&tsa_key).unwrap();
    let record = MajikSignatureRecordV2::sign(file, &key, None).unwrap();
    let request = record.build_tsa_request_payload(Some(TsaDigestScope::Content), None).unwrap();
    let timestamp = v2
        .sign_tsa(
            &request,
            &tsa_key,
            TsaIdentityV2 {
                id: "handler-api-tsa".into(),
                signer_fingerprint: tsa_key.fingerprint().to_string(),
            },
            Some(&SignTsaOptionsV2 {
                timestamp: Some("2026-12-10T00:00:00.000Z".into()),
                nonce: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
                id: Some("handler-api-tsa-token".into()),
                ..SignTsaOptionsV2::default()
            }),
        )
        .unwrap();
    let attested = record.with_tsa(timestamp, Some(&tsa_trust)).unwrap();
    let tsa_result = v2.verify_tsa(&attested, Some(&tsa_trust)).unwrap();
    assert!(tsa_result.valid && tsa_result.trusted, "{:?}", tsa_result.reason);

    let session_context = MajikSessionSigningContext {
        session_id: "handler-api-session".into(),
        challenge_id: "handler-api-one-time-challenge".into(),
        policy_hash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
    };
    let session_options = SessionFileSignOptionsV2 {
        session_context: session_context.clone(),
        algorithms: None,
        hash_algorithm: Some(HashAlgorithmId::Sha256),
        content_type: Some("text/plain".into()),
        timestamp: Some("2026-12-10T00:00:00.000Z".into()),
        mime_type: Some("text/plain".into()),
        valid_until: None,
        policy: None,
        expected_signers: None,
        existing_envelope: None,
        file_version: None,
        message: None,
        tsa: None,
        trusted_tsa_signer: None,
    };
    let session_signed = v2.sign_session_file(file, &key, &session_options).unwrap();
    let session_verify_options = SessionFileVerifyOptionsV2 {
        expected_session_contexts: HashMap::from([(v2_trust.signer_id.clone(), session_context)]),
        expected_signer_public_keys: HashMap::from([(v2_trust.signer_id.clone(), v2_trust)]),
        ..SessionFileVerifyOptionsV2::default()
    };
    let session_envelope = EnvelopeInputV2::Mjksig(session_signed.mjksig);
    let session_verified =
        v2.verify_session_file(&session_signed.blob, &session_envelope, &session_verify_options).unwrap();
    assert!(session_verified.valid, "{:?}", session_verified.reason);

    // Keep the V2 TSA request shape in the public API type surface too.
    let _: Option<MajikTsaRequestV2> = None;
}

