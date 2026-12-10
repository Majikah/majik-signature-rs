//! V2 TSA nested-wire validation and timestamp-boundary regression matrix.

mod common;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use common::new_key;
use majik_signature::protocol::v1::types::TsaDigestScope;
use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
use majik_signature::protocol::v2::types::{MajikTimestampV2, SignTsaOptionsV2, TsaIdentityV2};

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
