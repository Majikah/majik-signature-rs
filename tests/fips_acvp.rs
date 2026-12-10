//! Independent FIPS 204/205 pure-mode verification vectors from NIST's ACVP corpus.
//!
//! Source: https://github.com/usnistgov/ACVP-Server
//! Pinned ACVP-Server commit: c719d09ba78c58c8a2083f0967c23fafb2e088bc
//! ML-DSA FIPS 204: ML-DSA-sigVer-FIPS204, vector set 42, group 1, ML-DSA-44, tcId 1.
//! SLH-DSA FIPS 205: SLH-DSA-sigVer-FIPS205, vector set 53, group 19, SLH-DSA-SHA2-128s, tcId 258.
//!
//! The selected vectors are pure external-interface verification cases, including
//! accepted and rejected signatures across the ML-DSA and SLH-DSA parameter sets. These
//! test the raw primitive APIs including explicit context bytes. They are independent of
//! seeded Noble↔Rust interoperability fixtures and do not claim ACVP validation/certification.

use majik_signature::MajikSignatureHandler;

fn verify_acvp_vector(
    algorithm: &str,
    public_key_hex: &str,
    message_hex: &str,
    context_hex: &str,
    signature_hex: &str,
) {
    let public_key = hex::decode(public_key_hex).expect("NIST ACVP public key is valid hex");
    let message = hex::decode(message_hex).expect("NIST ACVP message is valid hex");
    let context = hex::decode(context_hex).expect("NIST ACVP context is valid hex");
    let signature = hex::decode(signature_hex).expect("NIST ACVP signature is valid hex");
    assert!(
        MajikSignatureHandler::verify_with_context(algorithm, &message, &signature, &public_key, &context)
            .expect("well-formed FIPS verification input must be accepted"),
        "{algorithm} must accept the published pure-mode ACVP vector"
    );

    let mut wrong_context = context.clone();
    if let Some(first) = wrong_context.first_mut() {
        *first ^= 0x01;
    } else {
        wrong_context.push(0x01);
    }
    assert!(
        !MajikSignatureHandler::verify_with_context(
            algorithm,
            &message,
            &signature,
            &public_key,
            &wrong_context,
        )
        .expect("well-formed FIPS input with a different context must be checked"),
        "{algorithm} must reject the same signature under a different context"
    );
}

#[derive(serde::Deserialize)]
struct SlhDsaAcvpFixture {
    id: String,
    algorithm: String,
    tg_id: u32,
    tc_id: u32,
    expected_valid: bool,
    public_key: String,
    message: String,
    context: String,
    signature: String,
}

fn reject_acvp_vector(
    algorithm: &str,
    public_key_hex: &str,
    message_hex: &str,
    context_hex: &str,
    signature_hex: &str,
) {
    let public_key = hex::decode(public_key_hex).expect("NIST ACVP public key is valid hex");
    let message = hex::decode(message_hex).expect("NIST ACVP message is valid hex");
    let context = hex::decode(context_hex).expect("NIST ACVP context is valid hex");
    let signature = hex::decode(signature_hex).expect("NIST ACVP signature is valid hex");
    assert!(
        !MajikSignatureHandler::verify_with_context(algorithm, &message, &signature, &public_key, &context,)
            .expect("well-formed negative ACVP vector must be processed"),
        "{algorithm} must reject the published negative ACVP vector"
    );
}

#[test]
fn fips205_slh_dsa_verifies_all_nist_acvp_pure_parameter_vectors() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!("fixtures/slh_dsa_acvp_fips205.json"))
        .expect("pinned NIST SLH-DSA ACVP fixture is valid JSON");
    let cases: Vec<SlhDsaAcvpFixture> = serde_json::from_value(fixture["cases"].clone())
        .expect("NIST SLH-DSA ACVP cases match the fixture schema");

    assert_eq!(
        cases.len(),
        13,
        "all twelve SLH-DSA parameter sets and two negative vectors should be represented"
    );

    for case in cases {
        assert!(case.tg_id > 0 && case.tc_id > 0, "invalid ACVP ids in {}", case.id);
        if case.expected_valid {
            verify_acvp_vector(
                &case.algorithm,
                &case.public_key,
                &case.message,
                &case.context,
                &case.signature,
            );
        } else {
            reject_acvp_vector(
                &case.algorithm,
                &case.public_key,
                &case.message,
                &case.context,
                &case.signature,
            );
        }
    }
}

#[derive(serde::Deserialize)]
struct MlDsaAcvpFixture {
    id: String,
    algorithm: String,
    tg_id: u32,
    tc_id: u32,
    expected_valid: bool,
    public_key: String,
    message: String,
    context: String,
    signature: String,
}

#[test]
fn fips204_ml_dsa_verifies_all_nist_acvp_pure_parameter_vectors() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!("fixtures/ml_dsa_acvp_fips204.json"))
        .expect("pinned NIST ML-DSA ACVP fixture is valid JSON");
    let cases: Vec<MlDsaAcvpFixture> = serde_json::from_value(fixture["cases"].clone())
        .expect("NIST ML-DSA ACVP cases match the fixture schema");

    assert_eq!(cases.len(), 6, "all three ML-DSA parameter sets must include positive and negative vectors");

    for case in cases {
        assert!(case.tg_id > 0 && case.tc_id > 0, "invalid ACVP ids in {}", case.id);
        if case.expected_valid {
            verify_acvp_vector(
                &case.algorithm,
                &case.public_key,
                &case.message,
                &case.context,
                &case.signature,
            );
        } else {
            reject_acvp_vector(
                &case.algorithm,
                &case.public_key,
                &case.message,
                &case.context,
                &case.signature,
            );
        }
    }
}

