//! Compile-time and runtime smoke tests for the crate-root V2-first API.

mod common;

use common::new_key;
use majik_signature::{
    ExpectedSignerInput, MajikSignatureRecordInput, MajikSignatureV2Facade as MajikSignature,
    VerificationOutput,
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
        majik_signature::protocol::v1::signature::MajikSignature::public_keys_from_majik_key(&key).unwrap(),
    );
    assert!(MajikSignature::verify(b"version dispatch", &record, &v1_trust, None).is_err());
}

#[test]
fn root_facade_fails_closed_across_record_compact_stream_and_json_entrypoints() {
    use std::io::Cursor;

    use majik_signature::core::hash::streaming::StreamingHashOptions;
    use majik_signature::protocol::v1::signature::MajikSignature as V1Record;
    use majik_signature::{ExpectedCompactSignerInput, MajikCompactSignatureInput};

    let key = new_key("root-facade-all-entrypoint-no-downgrade");
    let content = b"V1 and V2 facade entrypoints must never downgrade across trust models";
    let v1 = MajikSignature::sign_v1(content, &key, None).unwrap();
    let v2 = MajikSignature::sign(content, &key, None).unwrap();
    let v1_trust = V1Record::public_keys_from_majik_key(&key).unwrap();
    let v2_trust = MajikSignature::expected_signer_from_key(&key).unwrap();

    let v1_input = MajikSignatureRecordInput::V1(v1.clone());
    let v2_input = MajikSignatureRecordInput::V2(v2.clone());
    let v1_trusted = ExpectedSignerInput::V1(v1_trust.clone());
    let v2_trusted = ExpectedSignerInput::V2(v2_trust.clone());

    assert!(MajikSignature::verify(content, &v1_input, &v2_trusted, None).is_err());
    assert!(MajikSignature::verify(content, &v2_input, &v1_trusted, None).is_err());

    let mut v1_reader = Cursor::new(content);
    let mut v1_stream_options = StreamingHashOptions::default();
    assert!(MajikSignature::verify_stream(
        &mut v1_reader,
        &v1_input,
        &v2_trusted,
        None,
        &mut v1_stream_options,
    )
    .is_err());

    let mut v2_reader = Cursor::new(content);
    let mut v2_stream_options = StreamingHashOptions::default();
    assert!(MajikSignature::verify_stream(
        &mut v2_reader,
        &v2_input,
        &v1_trusted,
        None,
        &mut v2_stream_options,
    )
    .is_err());

    let v1_compact = v1.to_compact();
    let v2_compact = v2.to_compact();
    let v1_compact_trust = ExpectedCompactSignerInput::V1(v1_trust.clone());
    let v2_compact_trust = ExpectedCompactSignerInput::V2(v2_trust.clone());

    assert!(MajikSignature::from_compact(
        MajikCompactSignatureInput::V1(v1_compact.clone()),
        v2_compact_trust.clone(),
    )
    .is_err());
    assert!(MajikSignature::from_compact(
        MajikCompactSignatureInput::V2(v2_compact.clone()),
        v1_compact_trust.clone(),
    )
    .is_err());
    assert!(MajikSignature::verify_compact(
        content,
        MajikCompactSignatureInput::V1(v1_compact.clone()),
        v2_compact_trust.clone(),
        None,
    )
    .is_err());
    assert!(MajikSignature::verify_compact(
        content,
        MajikCompactSignatureInput::V2(v2_compact.clone()),
        v1_compact_trust.clone(),
        None,
    )
    .is_err());

    // JSON text, JSON values, and typed versions all dispatch by the declared
    // schema. A V1-shaped body relabelled as V2 must fail V2 parsing.
    let v1_json = serde_json::to_string(&v1.to_json()).unwrap();
    let v2_json = serde_json::to_string(&v2.to_json()).unwrap();
    assert!(matches!(MajikSignature::from_json_str(&v1_json).unwrap(), MajikSignatureRecordInput::V1(_)));
    assert!(matches!(MajikSignature::from_json_str(&v2_json).unwrap(), MajikSignatureRecordInput::V2(_)));
    assert!(MajikSignature::from_json_str(r#"{"version":3}"#).is_err());
    assert!(MajikSignature::from_json_str(r#"{"signerId":"legacy-without-version"}"#).is_err());

    let mut v1_shape_as_v2 = serde_json::to_value(v1.to_json()).unwrap();
    v1_shape_as_v2["version"] = serde_json::json!(2);
    assert!(MajikSignature::from_json_value(&v1_shape_as_v2).is_err());
    assert!(MajikSignature::from_compact(
        MajikCompactSignatureInput::V2(v2_compact),
        ExpectedCompactSignerInput::V2(v2_trust),
    )
    .is_ok());
}

#[test]
fn record_and_envelope_parsers_reject_cross_generation_json_cbor_and_binary_inputs() {
    use majik_signature::protocol::v1::envelope::MajikSignatureEnvelope as V1Envelope;
    use majik_signature::protocol::v1::signature::MajikSignature as V1Record;
    use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2 as V2Envelope;
    use majik_signature::protocol::v2::signature::MajikSignatureRecordV2 as V2Record;
    use majik_signature::protocol::v2::types::{MajikSignatureV2JSON, MultiSigEnvelopeV2JSON};

    let key = new_key("cross-generation-parser-matrix");
    let content = b"ordinary parsing must reject other-generation records";
    let v1_record = V1Record::sign(content, &key, None).unwrap();
    let v2_record = V2Record::sign(content, &key, None).unwrap();

    let v1_json = serde_json::to_value(v1_record.to_json()).unwrap();
    let v2_json = serde_json::to_value(v2_record.to_json()).unwrap();
    assert!(V1Record::from_json_value(&v2_json).is_err());
    let v1_as_v2: Result<MajikSignatureV2JSON, _> = serde_json::from_value(v1_json.clone());
    assert!(v1_as_v2
        .map(V2Record::from_json)
        .unwrap_or_else(|_| Err(majik_signature::MajikSignatureError::serialization(
            "V1 JSON is not a V2 record"
        )))
        .is_err());

    let v1_cbor = v1_record.to_cbor().unwrap();
    let v2_cbor = v2_record.to_cbor().unwrap();
    assert!(V1Record::from_cbor(&v2_cbor).is_err());
    assert!(V2Record::from_cbor(&v1_cbor).is_err());

    let v1_envelope = V1Envelope::empty().with_signature(v1_record.to_json()).unwrap();
    let v2_envelope = V2Envelope::empty().with_signature(&v2_record).unwrap();
    let v1_envelope_json = serde_json::to_value(v1_envelope.to_json()).unwrap();
    let v2_envelope_json = serde_json::to_value(v2_envelope.to_json()).unwrap();

    assert!(V1Envelope::from_json_value(v2_envelope_json.clone()).is_err());
    let v1_envelope_as_v2: Result<MultiSigEnvelopeV2JSON, _> =
        serde_json::from_value(v1_envelope_json.clone());
    assert!(v1_envelope_as_v2
        .map(V2Envelope::from_json)
        .unwrap_or_else(|_| Err(majik_signature::MajikSignatureError::serialization(
            "V1 JSON is not a V2 envelope"
        )))
        .is_err());

    let v1_envelope_cbor = v1_envelope.to_cbor().unwrap();
    let v2_envelope_cbor = v2_envelope.to_cbor().unwrap();
    assert!(V1Envelope::from_cbor(&v2_envelope_cbor).is_err());
    assert!(V2Envelope::from_cbor(&v1_envelope_cbor).is_err());

    let v1_container = v1_envelope.to_mjksig_bytes().unwrap();
    let v2_container = v2_envelope.to_mjksig_bytes().unwrap();
    assert!(V1Envelope::from_mjksig(&v2_container).is_err());

    // V2 loading intentionally supports both legacy JSON containers and
    // current-CBOR containers carrying a V1 logical schema.
    let migrated_container = V2Envelope::from_mjksig(&v1_container).unwrap();
    assert_eq!(migrated_container.to_json().version, 2);
    assert_eq!(migrated_container.signatures()[0].to_json().payload_version, 1);

    let legacy_json = v1_envelope.to_json_string().into_bytes();
    let mut legacy_json_container = majik_signature::core::constants::MJKSIG_MAGIC.to_vec();
    legacy_json_container.push(majik_signature::core::constants::MJKSIG_JSON_VERSION);
    legacy_json_container.push(0);
    legacy_json_container.extend_from_slice(&(legacy_json.len() as u32).to_be_bytes());
    legacy_json_container.extend_from_slice(&legacy_json);
    let migrated_json_container = V2Envelope::from_mjksig(&legacy_json_container).unwrap();
    assert_eq!(migrated_json_container.to_json().version, 2);
    assert_eq!(migrated_json_container.signatures()[0].to_json().payload_version, 1);

    // A legacy JSON container declaring logical V2 must fail closed when its
    // V2 payload is malformed; neither loader may reinterpret it as V1.
    let malformed_v2_json =
        serde_json::to_vec(&serde_json::json!({ "version": 2, "signatures": [] })).unwrap();
    let mut malformed_v2_json_container = majik_signature::core::constants::MJKSIG_MAGIC.to_vec();
    malformed_v2_json_container.push(majik_signature::core::constants::MJKSIG_JSON_VERSION);
    malformed_v2_json_container.push(0);
    malformed_v2_json_container.extend_from_slice(&(malformed_v2_json.len() as u32).to_be_bytes());
    malformed_v2_json_container.extend_from_slice(&malformed_v2_json);
    assert!(V1Envelope::from_mjksig(&malformed_v2_json_container).is_err());
    assert!(V2Envelope::from_mjksig(&malformed_v2_json_container).is_err());

    // A legacy JSON container carrying a malformed logical V2 envelope must
    // be rejected as V2; it must never be retried through the V1 envelope parser.
    let malformed_v2_json = serde_json::to_vec(&serde_json::json!({
        "version": 2,
        "signatures": []
    }))
    .unwrap();
    let mut malformed_v2_json_container = majik_signature::core::constants::MJKSIG_MAGIC.to_vec();
    malformed_v2_json_container.push(majik_signature::core::constants::MJKSIG_JSON_VERSION);
    malformed_v2_json_container.push(0);
    malformed_v2_json_container.extend_from_slice(&(malformed_v2_json.len() as u32).to_be_bytes());
    malformed_v2_json_container.extend_from_slice(&malformed_v2_json);
    assert!(V1Envelope::from_mjksig(&malformed_v2_json_container).is_err());
    assert!(V2Envelope::from_mjksig(&malformed_v2_json_container).is_err());

    // The explicit typed migration API has the same preservation contract.
    let migrated = V2Envelope::from_legacy_json(&v1_envelope.to_json()).unwrap();
    assert_eq!(migrated.to_json().version, 2);
    assert_eq!(migrated.signatures()[0].to_json().payload_version, 1);

    let trusted = MajikSignature::expected_signer_from_key(&key).unwrap();
    for envelope in [&migrated_container, &migrated] {
        assert!(envelope.signatures()[0].verify(content, &trusted, None).unwrap().valid);
    }
}

#[test]
fn root_facade_signature_json_string_enforces_the_utf8_byte_limit() {
    use majik_signature::core::constants::MAX_SIGNATURE_RECORD_JSON_BYTES;

    // This contains fewer UTF-8 characters than bytes, and still must be
    // rejected at the same byte boundary as the TypeScript facade.
    let oversized_multibyte = "é".repeat(MAX_SIGNATURE_RECORD_JSON_BYTES / 2 + 1);
    assert!(oversized_multibyte.len() > MAX_SIGNATURE_RECORD_JSON_BYTES);
    assert!(MajikSignature::from_json_str(&oversized_multibyte).is_err());

    // Size is checked before JSON parsing, so a large malformed string reports
    // the resource boundary rather than doing unbounded parser work.
    let oversized_invalid = " ".repeat(MAX_SIGNATURE_RECORD_JSON_BYTES + 1);
    let error = MajikSignature::from_json_str(&oversized_invalid).unwrap_err();
    assert!(error.to_string().contains("maximum supported size"));
}

#[test]
fn versioned_handler_facades_expose_embedded_detached_tsa_and_session_operations() {
    use std::collections::HashMap;

    use majik_signature::core::hash::HashAlgorithmId;
    use majik_signature::core::session_context::MajikSessionSigningContext;
    use majik_signature::protocol::v1::handler::MajikSignatureV1;
    use majik_signature::protocol::v1::signature::MajikSignature as V1Record;
    use majik_signature::protocol::v1::types::TsaDigestScope;
    use majik_signature::protocol::v2::embed::{EnvelopeInputV2, VerifyFileV2Options};
    use majik_signature::protocol::v2::handler::MajikSignatureV2;
    use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
    use majik_signature::protocol::v2::types::{
        SessionFileSignOptionsV2, SessionFileVerifyOptionsV2, SignTsaOptionsV2, TsaIdentityV2,
    };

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
}

#[test]
fn protocol_file_handler_trait_dispatches_v1_and_v2_file_operations_generically() {
    use majik_signature::protocol::protocol_handler::{
        ProtocolFileDetachedSignInput, ProtocolFileDetachedVerifyInput, ProtocolFileHandler,
        ProtocolFileSignInput, ProtocolFileVerifyInput, ProtocolSealFileInput, ProtocolSealFileOptionsV1,
        ProtocolSealFileOptionsV2, ProtocolSignTsaInput,
    };
    use majik_signature::protocol::v1::envelope::EnvelopeInput as EnvelopeInputV1;
    use majik_signature::protocol::v1::handler::MajikSignatureV1;
    use majik_signature::protocol::v1::types::TsaDigestScope;
    use majik_signature::protocol::v2::embed::EnvelopeInputV2;
    use majik_signature::protocol::v2::handler::MajikSignatureV2;
    use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
    use majik_signature::protocol::v2::types::{SignTsaOptionsV2, TsaIdentityV2};

    fn verify_generic<H: ProtocolFileHandler>(
        handler: &H,
        file: &[u8],
        signer: &H::Signer,
        options: Option<&H::FileVerifyOptions>,
    ) -> majik_signature::core::errors::MajikSignatureResult<H::FileVerification> {
        ProtocolFileHandler::verify_file(handler, ProtocolFileVerifyInput { file, signer, options })
    }

    let key = new_key("generic-protocol-file-handler");
    let file = b"generic protocol file handler API";

    let v1 = MajikSignatureV1;
    let v1_signed =
        ProtocolFileHandler::sign_file(&v1, ProtocolFileSignInput { file, key: &key, options: None })
            .unwrap();
    let v1_trust = v1.public_keys_from_majik_key(&key).unwrap();
    let v1_verified = verify_generic(&v1, &v1_signed.blob, &v1_trust, None).unwrap();
    assert!(v1_verified.iter().all(|result| result.valid));

    let v1_detached = ProtocolFileHandler::sign_file_detached(
        &v1,
        ProtocolFileDetachedSignInput { file, key: &key, options: None },
    )
    .unwrap();
    let v1_detached_verified = ProtocolFileHandler::verify_file_detached(
        &v1,
        ProtocolFileDetachedVerifyInput {
            file: &v1_detached.blob,
            envelope: EnvelopeInputV1::Envelope(v1_detached.envelope.clone()),
            signer: &v1_trust,
            options: None,
        },
    )
    .unwrap();
    assert!(v1_detached_verified.iter().all(|result| result.valid));

    let v1_sealed = ProtocolFileHandler::seal_file(
        &v1,
        ProtocolSealFileInput {
            file: &v1_signed.blob,
            sealer: &key,
            options: Some(&ProtocolSealFileOptionsV1::default()),
        },
    )
    .unwrap();
    assert!(!v1_sealed.blob.is_empty());

    let v2 = MajikSignatureV2;
    let v2_trust = v2.expected_signer_from_key(&key).unwrap();
    let v2_signed =
        ProtocolFileHandler::sign_file(&v2, ProtocolFileSignInput { file, key: &key, options: None })
            .unwrap();
    let v2_verified = verify_generic(&v2, &v2_signed.blob, &v2_trust, None).unwrap();
    assert!(v2_verified.valid, "{:?}", v2_verified.reason);

    let v2_detached = ProtocolFileHandler::sign_file_detached(
        &v2,
        ProtocolFileDetachedSignInput { file, key: &key, options: None },
    )
    .unwrap();
    let v2_detached_verified = ProtocolFileHandler::verify_file_detached(
        &v2,
        ProtocolFileDetachedVerifyInput {
            file: &v2_detached.blob,
            envelope: EnvelopeInputV2::Mjksig(v2_detached.mjksig.clone()),
            signer: &v2_trust,
            options: None,
        },
    )
    .unwrap();
    assert!(v2_detached_verified.valid, "{:?}", v2_detached_verified.reason);

    let v2_sealed = ProtocolFileHandler::seal_file(
        &v2,
        ProtocolSealFileInput {
            file: &v2_signed.blob,
            sealer: &v2_trust.signer_id,
            options: Some(&ProtocolSealFileOptionsV2::default()),
        },
    )
    .unwrap();
    assert!(!v2_sealed.0.is_empty());

    let tsa_key = new_key("generic-protocol-tsa");
    let signature = MajikSignatureRecordV2::sign(file, &key, None).unwrap();
    let request = signature.build_tsa_request_payload(Some(TsaDigestScope::Content), None).unwrap();
    let identity = TsaIdentityV2 {
        id: "generic-protocol-tsa".into(),
        signer_fingerprint: tsa_key.fingerprint().to_string(),
    };
    let token = ProtocolFileHandler::sign_tsa(
        &v2,
        ProtocolSignTsaInput {
            request: &request,
            key: &tsa_key,
            tsa: identity,
            options: Some(&SignTsaOptionsV2 {
                timestamp: Some("2026-12-10T00:00:00.000Z".into()),
                nonce: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
                ..Default::default()
            }),
        },
    )
    .unwrap();
    assert_eq!(token.payload.tsa.id, "generic-protocol-tsa");
}

#[test]
fn root_facade_migrates_and_rehydrates_compact_v1_and_v2_records() {
    use majik_signature::protocol::v1::signature::MajikSignature as MajikSignatureV1Record;
    use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
    use majik_signature::protocol::v2::types::ExpectedSignerV2;
    use majik_signature::{ExpectedCompactSignerInput, MajikCompactSignatureInput};

    let key = new_key("root-facade-compact-parity");
    let content = b"root facade compact migration and verification";

    let v1 = MajikSignature::sign_v1(content, &key, None).unwrap();
    let v1_trust = MajikSignatureV1Record::public_keys_from_majik_key(&key).unwrap();
    let migrated = MajikSignature::migrate_v1_to_v2(&v1).unwrap();
    assert_eq!(migrated.to_json().payload_version, 1);
    assert!(
        migrated
            .verify(
                content,
                &ExpectedSignerV2::from_majik_key(&key, &["classic:ed25519".into(), "pq:ml-dsa-87".into()])
                    .unwrap(),
                None,
            )
            .unwrap()
            .valid
    );

    let compact_v1 = v1.to_compact();
    let restored_v1 = MajikSignature::from_compact(
        MajikCompactSignatureInput::V1(compact_v1.clone()),
        ExpectedCompactSignerInput::V1(v1_trust.clone()),
    )
    .unwrap();
    assert!(matches!(restored_v1, MajikSignatureRecordInput::V1(_)));
    let verified_v1 = MajikSignature::verify_compact(
        content,
        MajikCompactSignatureInput::V1(compact_v1.clone()),
        ExpectedCompactSignerInput::V1(v1_trust),
        None,
    )
    .unwrap();
    assert!(matches!(verified_v1, VerificationOutput::V1(result) if result.valid));

    let v2 = MajikSignatureRecordV2::sign(content, &key, None).unwrap();
    let v2_trust =
        ExpectedSignerV2::from_majik_key(&key, &["classic:ed25519".into(), "pq:ml-dsa-87".into()]).unwrap();
    let compact_v2 = v2.to_compact();
    let restored_v2 = MajikSignature::from_compact(
        MajikCompactSignatureInput::V2(compact_v2.clone()),
        ExpectedCompactSignerInput::V2(v2_trust.clone()),
    )
    .unwrap();
    assert!(matches!(restored_v2, MajikSignatureRecordInput::V2(_)));
    let verified_v2 = MajikSignature::verify_compact(
        content,
        MajikCompactSignatureInput::V2(compact_v2),
        ExpectedCompactSignerInput::V2(v2_trust),
        None,
    )
    .unwrap();
    assert!(matches!(verified_v2, VerificationOutput::V2(result) if result.valid));

    assert!(MajikSignature::from_compact(
        MajikCompactSignatureInput::V1(v1.to_compact()),
        ExpectedCompactSignerInput::V2(
            ExpectedSignerV2::from_majik_key(&key, &["classic:ed25519".into(), "pq:ml-dsa-87".into(),])
                .unwrap()
        ),
    )
    .is_err());
}

#[test]
fn root_facade_exposes_v2_file_seal_tsa_and_signroom_workflows() {
    use std::collections::HashMap;

    use majik_signature::core::hash::HashAlgorithmId;
    use majik_signature::core::session_context::MajikSessionSigningContext;
    use majik_signature::protocol::v1::types::TsaDigestScope;
    use majik_signature::protocol::v2::embed::{EnvelopeInputV2, VerifyFileV2Options};
    use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
    use majik_signature::protocol::v2::types::{
        MajikTsaRequestV2, SessionFileSignOptionsV2, SessionFileVerifyOptionsV2, SignTsaOptionsV2,
        TsaIdentityV2,
    };

    let key = new_key("root-facade-v2-workflows");
    let content = b"root facade V2 file and SignRoom parity";
    let trusted = MajikSignature::expected_signer_from_key(&key).unwrap();
    let verify_options = VerifyFileV2Options {
        expected_signers: Some(vec![trusted.clone()]),
        ..VerifyFileV2Options::default()
    };

    let embedded = MajikSignature::sign_file(content, &key, None).unwrap();
    assert!(MajikSignature::verify_file(&embedded.blob, Some(&verify_options)).unwrap().valid);

    let detached = MajikSignature::sign_file_detached(content, &key, None).unwrap();
    let sidecar = EnvelopeInputV2::Mjksig(detached.mjksig.clone());
    assert!(
        MajikSignature::verify_file_detached(&detached.blob, &sidecar, Some(&verify_options)).unwrap().valid
    );

    let extracted = MajikSignature::extract_envelope(&embedded.blob, Some("text/plain"), false)
        .unwrap()
        .expect("embedded envelope");
    assert_eq!(extracted.0.version, 2);

    let sealed = MajikSignature::seal_file(
        &embedded.blob,
        &trusted.signer_id,
        Some("2026-12-10T00:00:00.000Z"),
        Some("text/plain"),
        false,
        Some(HashAlgorithmId::Sha3_512),
    )
    .unwrap();
    assert!(!sealed.0.is_empty());

    let tsa_key = new_key("root-facade-tsa");
    let tsa_trust = MajikSignature::expected_signer_from_key(&tsa_key).unwrap();
    let record = MajikSignatureRecordV2::sign(content, &key, None).unwrap();
    let request = record.build_tsa_request_payload(Some(TsaDigestScope::Content), None).unwrap();
    let token = MajikSignature::sign_tsa(
        &request,
        &tsa_key,
        TsaIdentityV2 { id: "root-facade-tsa".into(), signer_fingerprint: tsa_key.fingerprint().to_string() },
        Some(&SignTsaOptionsV2 {
            timestamp: Some("2026-12-10T00:00:00.000Z".into()),
            nonce: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
            ..Default::default()
        }),
    )
    .unwrap();
    let attested = record.with_tsa(token, Some(&tsa_trust)).unwrap();
    assert!(MajikSignature::verify_tsa(&attested, Some(&tsa_trust)).unwrap().trusted);

    let session_context = MajikSessionSigningContext {
        session_id: "root-facade-session".into(),
        challenge_id: "root-facade-challenge".into(),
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
    let session_signed = MajikSignature::sign_session_file(content, &key, &session_options).unwrap();
    let session_verify = SessionFileVerifyOptionsV2 {
        expected_session_contexts: HashMap::from([(trusted.signer_id.clone(), session_context)]),
        expected_signer_public_keys: HashMap::from([(trusted.signer_id.clone(), trusted)]),
        ..SessionFileVerifyOptionsV2::default()
    };
    let session_envelope = EnvelopeInputV2::Mjksig(session_signed.mjksig);
    assert!(
        MajikSignature::verify_session_file(&session_signed.blob, &session_envelope, &session_verify,)
            .unwrap()
            .valid
    );

    let _: Option<MajikTsaRequestV2> = None;
}

#[test]
fn crate_root_version_dispatch_rejects_unknown_schemas_and_never_downgrades_malformed_v2() {
    let key = new_key("root-version-dispatch-fail-closed");
    let legacy = MajikSignature::sign_v1(b"version dispatch fail-closed", &key, None).unwrap();
    let mut masquerading_v2 = serde_json::to_value(legacy.to_json()).unwrap();
    masquerading_v2["version"] = serde_json::json!(2);

    // A malformed object declaring V2 must fail V2 parsing; it must never be
    // retried as a valid V1 signature merely because its payload resembles V1.
    let error = MajikSignature::from_json_value(&masquerading_v2).unwrap_err();
    assert!(error.to_string().contains("V2") || error.to_string().contains("version"), "{error}");

    let unsupported = serde_json::json!({"version": 3});
    let error = MajikSignature::from_json_value(&unsupported).unwrap_err();
    assert!(error.to_string().contains("Unsupported signature schema version"), "{error}");
}
#[test]
fn mjksmap_legacy_container_header_never_downgrades_a_non_v1_logical_schema() {
    use majik_signature::core::constants::{MJKSMAP_JSON_VERSION, MJKSMAP_MAGIC};
    use majik_signature::protocol::v1::mjksmap::MajikSignatureMap as MajikSignatureMapV1;
    use majik_signature::protocol::v2::mjksmap::MajikSignatureMapV2;
    use majik_signature::utils::{inspect_majik_artifact, migrate_to_latest_bytes, MajikArtifactValidation};

    let legacy_json = serde_json::to_value(MajikSignatureMapV1::empty().to_json()).unwrap();
    let legacy_payload = serde_json::to_vec(&legacy_json).unwrap();
    let mut valid_v1 = MJKSMAP_MAGIC.to_vec();
    valid_v1.push(MJKSMAP_JSON_VERSION);
    valid_v1.push(0);
    valid_v1.extend_from_slice(&(legacy_payload.len() as u32).to_be_bytes());
    valid_v1.extend_from_slice(&legacy_payload);
    assert!(MajikSignatureMapV1::from_mjksmap(&valid_v1).is_ok());
    assert!(MajikSignatureMapV2::from_mjksmap(&valid_v1).is_ok());

    for claimed_version in [2, 99] {
        let mut contradictory = legacy_json.clone();
        contradictory["version"] = serde_json::json!(claimed_version);
        let payload = serde_json::to_vec(&contradictory).unwrap();

        let mut container = MJKSMAP_MAGIC.to_vec();
        container.push(MJKSMAP_JSON_VERSION);
        container.push(0);
        container.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        container.extend_from_slice(&payload);

        assert!(
            MajikSignatureMapV1::from_mjksmap(&container).is_err(),
            "V1 parser must reject a logical schema version of {claimed_version}"
        );
        assert!(
            MajikSignatureMapV2::from_mjksmap(&container).is_err(),
            "V2 migration loader must not treat a non-V1 JSON payload as legacy V1"
        );
        assert!(
            migrate_to_latest_bytes(&container).is_err(),
            "latest migration must not repair an invalid version declaration by downgrading"
        );

        let inspection = inspect_majik_artifact(&container, true);
        assert_eq!(
            inspection.validation,
            MajikArtifactValidation::Invalid,
            "inspection must not report a contradictory container as valid"
        );
        assert!(!inspection.supported);
        assert!(inspection.schema_version.is_none());
    }
}

#[test]
fn malformed_logical_v2_cbor_container_never_falls_back_to_v1() {
    use ciborium::value::Value;
    use majik_signature::core::cbor::{decode_cbor, encode_cbor};
    use majik_signature::core::constants::{MJKSIG_CBOR_VERSION, MJKSIG_MAGIC};
    use majik_signature::protocol::v1::envelope::MajikSignatureEnvelope as V1Envelope;
    use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2 as V2Envelope;
    use majik_signature::utils::{inspect_majik_artifact, migrate_to_latest_bytes, MajikArtifactValidation};

    let key = new_key("binary-v2-no-downgrade");
    let signature = MajikSignature::sign(b"malformed V2 binary envelope", &key, None).unwrap();
    let valid = V2Envelope::empty().with_signature(&signature).unwrap();
    let mut logical = decode_cbor(&valid.to_cbor().unwrap()).unwrap();

    let Value::Map(fields) = &mut logical else {
        panic!("V2 envelope CBOR must have a map root");
    };
    let signatures = fields
        .iter_mut()
        .find_map(|(key, value)| match key {
            Value::Text(key) if key == "signatures" => Some(value),
            _ => None,
        })
        .expect("V2 envelope CBOR contains signatures");
    *signatures = Value::Array(vec![Value::Null]);

    let payload = encode_cbor(&logical).unwrap();
    let mut container = MJKSIG_MAGIC.to_vec();
    container.push(MJKSIG_CBOR_VERSION);
    container.push(0);
    container.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    container.extend_from_slice(&payload);

    assert!(V1Envelope::from_mjksig(&container).is_err());
    assert!(V2Envelope::from_mjksig(&container).is_err());
    assert!(migrate_to_latest_bytes(&container).is_err());

    let inspection = inspect_majik_artifact(&container, true);
    assert_eq!(inspection.validation, MajikArtifactValidation::Invalid);
    assert!(!inspection.supported);
    assert!(inspection.schema_version.is_none());
}

#[test]
fn v2_record_json_cbor_compact_and_serialized_forms_roundtrip_fail_closed() {
    use majik_signature::protocol::v2::embed::MajikSignatureEmbedV2;
    use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
    use majik_signature::DEFAULT_SIGNATURE_ALGORITHMS;

    let key = new_key("v2-record-serialization-boundaries");
    let content = b"V2 record model encodings preserve one canonical signature contract";
    let record = MajikSignatureRecordV2::sign(content, &key, None).unwrap();
    let expected_algorithms: Vec<String> =
        DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|value| (*value).to_string()).collect();
    let trusted = MajikSignatureEmbedV2::expected_signer_from_key(&key, &expected_algorithms).unwrap();

    // JSON, raw CBOR, and canonical Base64 serialization must all reconstruct
    // the same validated logical record.
    let json = record.to_json();
    assert_eq!(MajikSignatureRecordV2::from_json(json.clone()).unwrap().to_json(), json);

    let cbor = record.to_cbor().unwrap();
    let from_cbor = MajikSignatureRecordV2::from_cbor(&cbor).unwrap();
    assert_eq!(from_cbor.to_json(), json);

    let serialized = record.serialize().unwrap();
    assert_eq!(record.to_string().unwrap(), serialized);
    let from_serialized = MajikSignatureRecordV2::deserialize(&serialized).unwrap();
    assert_eq!(from_serialized.to_json(), json);

    for candidate in [&record, &from_cbor, &from_serialized] {
        candidate.validate().unwrap();
        let verification = candidate.verify(content, &trusted, None).unwrap();
        assert!(verification.valid, "{:?}", verification.reason);
    }

    // Compact data deliberately excludes public keys. Rehydration is possible
    // only with a separately resolved, complete trusted key set.
    let compact = record.to_compact();
    assert_eq!(compact.v, 2);
    let from_compact = MajikSignatureRecordV2::from_compact(compact.clone(), &trusted).unwrap();
    assert_eq!(from_compact.to_json(), json);
    assert!(from_compact.verify(content, &trusted, None).unwrap().valid);

    let mut unsupported_compact_version = compact.clone();
    unsupported_compact_version.v = 1;
    assert!(MajikSignatureRecordV2::from_compact(unsupported_compact_version, &trusted).is_err());

    let mut wrong_compact_signer = compact.clone();
    wrong_compact_signer.signer_id.push('x');
    assert!(MajikSignatureRecordV2::from_compact(wrong_compact_signer, &trusted).is_err());

    let mut wrong_compact_algorithms = compact.clone();
    wrong_compact_algorithms.signatures[0].alg = "pq:fn-dsa-512".into();
    assert!(MajikSignatureRecordV2::from_compact(wrong_compact_algorithms, &trusted).is_err());

    let mut incomplete_trust = trusted.clone();
    incomplete_trust.keys.clear();
    assert!(MajikSignatureRecordV2::from_compact(compact, &incomplete_trust).is_err());

    // Invalid UTF-8/JSON, malformed Base64, and noncanonical Base64 must fail
    // closed instead of being normalized into a different record.
    assert!(MajikSignatureRecordV2::deserialize("").is_err());
    assert!(MajikSignatureRecordV2::deserialize("not-base64!").is_err());
    assert!(MajikSignatureRecordV2::deserialize("AA==").is_err());
    let noncanonical = format!("{serialized}=");
    assert!(MajikSignatureRecordV2::deserialize(&noncanonical).is_err());

    let mut cbor_with_trailing_item = cbor;
    cbor_with_trailing_item.push(0xf6);
    assert!(MajikSignatureRecordV2::from_cbor(&cbor_with_trailing_item).is_err());
}

#[test]
fn v2_record_exposes_typescript_equivalent_inspection_and_expiry_helpers() {
    use jiff::Timestamp;
    use majik_signature::protocol::v2::embed::MajikSignatureEmbedV2;
    use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
    use majik_signature::protocol::v2::types::SignOptionsV2;
    use majik_signature::DEFAULT_SIGNATURE_ALGORITHMS;

    let key = new_key("v2-record-public-inspection");
    let content = b"V2 convenience accessors retain structural and expiry semantics";
    let expiry = "2026-12-11T12:00:00.000Z";
    let options = SignOptionsV2 {
        valid_until: Some(expiry.into()),
        content_type: Some("text/plain".into()),
        timestamp: Some("2026-12-11T11:00:00.000Z".into()),
        ..SignOptionsV2::default()
    };
    let record = MajikSignatureRecordV2::sign(content, &key, Some(&options)).unwrap();
    let algorithms: Vec<String> =
        DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|value| (*value).to_string()).collect();
    let trusted = MajikSignatureEmbedV2::expected_signer_from_key(&key, &algorithms).unwrap();

    assert_eq!(record.version(), 2);
    assert_eq!(record.payload_version(), 2);
    assert_eq!(record.signer_id(), trusted.signer_id);
    assert_eq!(record.keys().len(), 2);
    assert_eq!(record.content_type(), Some("text/plain"));
    assert_eq!(record.timestamp(), "2026-12-11T11:00:00.000Z");
    assert_eq!(record.signatures().len(), 2);
    assert!(record.content_hash().is_ok());
    assert_eq!(record.valid_until(), Some(expiry));
    assert_eq!(record.allowlist_hash().unwrap(), None);
    assert_eq!(record.version_chain_hash().unwrap(), None);
    assert_eq!(record.session_context_hash().unwrap(), None);
    assert_eq!(record.policy_hash().unwrap(), None);
    assert_eq!(record.tsa(), None);
    assert!(!record.has_tsa());
    assert_eq!(record.extract_public_keys(), trusted);
    assert!(record.is_valid());
    assert!(!record.is_expired(Some("2026-12-11T11:59:59.999Z".parse::<Timestamp>().unwrap())));
    assert!(!record.is_expired(Some(expiry.parse::<Timestamp>().unwrap())));
    assert!(record.is_expired(Some("2026-12-11T12:00:00.001Z".parse::<Timestamp>().unwrap())));
    let never_expires = MajikSignatureRecordV2::sign(content, &key, None).unwrap();
    assert_eq!(never_expires.valid_until(), None);
    assert!(!never_expires.is_expired(None));
}
