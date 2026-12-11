//! V2 TSA nested-wire validation and timestamp-boundary regression matrix.

mod common;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use common::new_key;
use majik_signature::protocol::v1::types::TsaDigestScope;
use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
use majik_signature::protocol::v2::types::{
    ExpectedSignerV2, MajikTimestampV2, SignTsaOptionsV2, TsaIdentityV2,
};
use majik_signature::{MajikSignatureEmbedV2, DEFAULT_SIGNATURE_ALGORITHMS};

const FIXED_NONCE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn fixtures() -> (MajikSignatureRecordV2, MajikTimestampV2) {
    let subject_key = new_key("tsa-payload-matrix-subject");
    let tsa_key = new_key("tsa-payload-matrix-authority");
    let subject = MajikSignatureRecordV2::sign(b"TSA payload validation matrix", &subject_key, None).unwrap();
    let request = subject.build_tsa_request_payload(Some(TsaDigestScope::Content), None).unwrap();
    let identity =
        TsaIdentityV2 { id: "matrix-tsa".into(), signer_fingerprint: tsa_key.fingerprint().to_string() };
    let options = SignTsaOptionsV2 {
        timestamp: Some("2026-12-10T00:00:00.000Z".into()),
        nonce: Some(FIXED_NONCE.into()),
        id: Some("matrix-token".into()),
        ..SignTsaOptionsV2::default()
    };
    let token = MajikSignatureRecordV2::sign_tsa(&request, &tsa_key, identity, Some(&options)).unwrap();
    (subject, token)
}

fn assert_token_shape_rejected(
    subject: &MajikSignatureRecordV2,
    baseline: &MajikTimestampV2,
    label: &str,
    mutate: impl FnOnce(&mut MajikTimestampV2),
) {
    let mut token = baseline.clone();
    mutate(&mut token);
    let mut record = subject.to_json();
    record.tsa = Some(Box::new(token));
    let result = MajikSignatureRecordV2::from_json(record);
    assert!(result.is_err(), "{label} must fail V2 nested TSA structural validation");
}

#[test]
fn v2_tsa_timestamp_payload_rejects_invalid_calendar_and_clock_boundaries() {
    let (subject, token) = fixtures();
    assert_token_shape_rejected(&subject, &token, "nonexistent calendar day", |value| {
        value.payload.timestamp = "2026-02-30T00:00:00.000Z".into();
    });
    assert_token_shape_rejected(&subject, &token, "month overflow", |value| {
        value.payload.timestamp = "2026-13-10T00:00:00.000Z".into();
    });
    assert_token_shape_rejected(&subject, &token, "seconds overflow", |value| {
        value.payload.timestamp = "2026-12-10T00:00:61.000Z".into();
    });
    assert_token_shape_rejected(&subject, &token, "non-date payload", |value| {
        value.payload.timestamp = "not-a-timestamp".into();
    });

    // The parser deliberately accepts ISO leap-second notation. It is
    // distinct from seconds overflow, which must be rejected above.
    let mut leap_second = token.clone();
    leap_second.payload.timestamp = "2026-12-10T00:00:60.000Z".into();
    let mut leap_second_record = subject.to_json();
    leap_second_record.tsa = Some(Box::new(leap_second));
    assert!(MajikSignatureRecordV2::from_json(leap_second_record).is_ok());

    // This exact UTC millisecond boundary is valid and round-trips through the
    // same structural validator used by both JSON and CBOR input.
    let mut record = subject.to_json();
    record.tsa = Some(Box::new(token));
    assert!(MajikSignatureRecordV2::from_json(record).is_ok());
}

#[test]
fn v2_tsa_token_and_identity_fields_reject_empty_or_oversized_values() {
    let (subject, token) = fixtures();
    assert_token_shape_rejected(&subject, &token, "empty token id", |value| value.id.clear());
    assert_token_shape_rejected(&subject, &token, "blank token id", |value| value.id = "  ".into());
    assert_token_shape_rejected(&subject, &token, "oversized token id", |value| value.id = "x".repeat(4096));
    assert_token_shape_rejected(&subject, &token, "empty authority id", |value| value.payload.tsa.id.clear());
    assert_token_shape_rejected(&subject, &token, "blank authority id", |value| {
        value.payload.tsa.id = " ".into()
    });
    assert_token_shape_rejected(&subject, &token, "oversized authority id", |value| {
        value.payload.tsa.id = "x".repeat(4096);
    });
    assert_token_shape_rejected(&subject, &token, "empty signer fingerprint", |value| {
        value.payload.tsa.signer_fingerprint.clear();
    });
}

#[test]
fn v2_tsa_nonce_and_digest_fields_reject_malformed_serialized_values() {
    let (subject, token) = fixtures();
    for nonce in ["!not-base64", "AA==", ""] {
        assert_token_shape_rejected(&subject, &token, "malformed nonce", |value| {
            value.payload.nonce = nonce.into();
        });
    }

    let mut noncanonical = BASE64.encode([0u8; 32]).into_bytes();
    let final_data_character = noncanonical.len() - 2;
    noncanonical[final_data_character] = b'B';
    let noncanonical = String::from_utf8(noncanonical).unwrap();
    assert_token_shape_rejected(&subject, &token, "noncanonical nonce padding bits", |value| {
        value.payload.nonce = noncanonical;
    });

    assert_token_shape_rejected(&subject, &token, "wrong digest length", |value| {
        value.payload.digest.hash.hash = "00".repeat(31);
    });
    assert_token_shape_rejected(&subject, &token, "unknown digest algorithm", |value| {
        value.payload.digest.hash.alg = "hash:unknown".into();
    });
    assert_token_shape_rejected(&subject, &token, "invalid nested signature bytes", |value| {
        value.signature.signatures[0].signature = "AA==".into();
    });
}

#[test]
fn v2_tsa_identity_mismatch_is_a_verification_failure_not_a_shape_acceptance() {
    let (subject, mut token) = fixtures();
    token.payload.tsa.signer_fingerprint = "not-the-token-signing-key".into();
    let mut record = subject.to_json();
    record.tsa = Some(Box::new(token));
    let parsed = MajikSignatureRecordV2::from_json(record).unwrap();
    let result = parsed.verify_tsa(None).unwrap();
    assert!(!result.valid);
    assert!(result.reason.as_deref().is_some_and(|reason| reason.contains("fingerprint")));
}

#[test]
fn v2_tsa_token_and_trusted_signer_roundtrip_preserve_authority_verification() {
    let subject_key = new_key("tsa-serialization-subject");
    let tsa_key = new_key("tsa-serialization-authority");
    let subject = MajikSignatureRecordV2::sign(
        b"TSA trust serialization must not change the authority identity",
        &subject_key,
        None,
    )
    .unwrap();
    let request = subject.build_tsa_request_payload(Some(TsaDigestScope::Signature), None).unwrap();
    let algorithms = DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| (*id).to_string()).collect::<Vec<_>>();
    let trusted_authority = MajikSignatureEmbedV2::expected_signer_from_key(&tsa_key, &algorithms).unwrap();

    let trust_bytes = serde_json::to_vec(&trusted_authority).unwrap();
    let restored_trust: ExpectedSignerV2 = serde_json::from_slice(&trust_bytes).unwrap();
    assert_eq!(restored_trust, trusted_authority);

    let identity = TsaIdentityV2 {
        id: "tsa.serialization.test".into(),
        signer_fingerprint: tsa_key.fingerprint().to_string(),
    };
    let token = MajikSignatureRecordV2::sign_tsa(
        &request,
        &tsa_key,
        identity,
        Some(&SignTsaOptionsV2 {
            timestamp: Some("2026-12-10T00:00:00.000Z".into()),
            nonce: Some(FIXED_NONCE.into()),
            id: Some("tsa-serialization-token".into()),
            ..SignTsaOptionsV2::default()
        }),
    )
    .unwrap();
    let token_bytes = serde_json::to_vec(&token).unwrap();
    let restored_token: MajikTimestampV2 = serde_json::from_slice(&token_bytes).unwrap();
    assert_eq!(restored_token, token);

    let attested = subject.with_tsa(restored_token, Some(&restored_trust)).unwrap();
    let json_roundtrip = MajikSignatureRecordV2::from_json(attested.to_json()).unwrap();
    let cbor_roundtrip = MajikSignatureRecordV2::from_cbor(&attested.to_cbor().unwrap()).unwrap();

    for record in [&attested, &json_roundtrip, &cbor_roundtrip] {
        let result = record.verify_tsa(Some(&restored_trust)).unwrap();
        assert!(result.valid, "{:?}", result.reason);
        assert!(result.trusted, "{:?}", result.reason);
        assert_eq!(result.tsa_id.as_deref(), Some("tsa.serialization.test"));
        assert_eq!(result.signer_id.as_deref(), Some(tsa_key.fingerprint()));
    }

    let untrusted_record = cbor_roundtrip;
    let wrong_authority = new_key("tsa-serialization-wrong-authority");
    let wrong_trust = MajikSignatureEmbedV2::expected_signer_from_key(&wrong_authority, &algorithms).unwrap();
    let rejected = untrusted_record.verify_tsa(Some(&wrong_trust)).unwrap();
    assert!(!rejected.trusted);
}


#[test]
fn v2_tsa_signing_record_cannot_itself_carry_an_attached_tsa_token() {
    let (subject, token) = fixtures();
    let mut nested_token = token.clone();
    let mut tsa_signing_record = (*nested_token.signature).clone();
    tsa_signing_record.tsa = Some(Box::new(token));
    nested_token.signature = Box::new(tsa_signing_record);

    let mut record = subject.to_json();
    record.tsa = Some(Box::new(nested_token));
    let error = MajikSignatureRecordV2::from_json(record).unwrap_err();
    assert!(
        error.to_string().contains("A TSA signing record must not contain a nested TSA token"),
        "{error}"
    );
}
