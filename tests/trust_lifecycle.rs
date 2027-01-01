use majik_signature::bytes_to_base64;
use majik_signature::core::trust::{
    evaluate_signer_trust, IdentityTrustStatus, TrustEvaluationContext, TrustEvaluationStatus, TrustPurpose,
    TrustReasonCode, TrustedKeyResolution, TrustedKeyStatus, TrustedSignerResolution,
};
use majik_signature::ExpectedSignerV3;
use majik_signature::SignerKeyEntryV3;

fn subject() -> ExpectedSignerV3 {
    ExpectedSignerV3 {
        signer_id: bytes_to_base64(&[0x11; 32]),
        keys: vec![SignerKeyEntryV3 {
            id: "classic:ed25519".into(),
            public_key: bytes_to_base64(&[0x22; 32]),
        }],
    }
}

fn resolution(subject: &ExpectedSignerV3) -> TrustedSignerResolution {
    TrustedSignerResolution {
        signer_id: subject.signer_id.clone(),
        identity_status: IdentityTrustStatus::Trusted,
        authorized_purposes: vec![TrustPurpose::Signer, TrustPurpose::Sealer],
        keys: vec![TrustedKeyResolution {
            id: "classic:ed25519".into(),
            public_key: subject.keys[0].public_key.clone(),
            status: TrustedKeyStatus::Active,
            valid_from: None,
            valid_until: None,
            retired_at: None,
            revoked_at: None,
        }],
        authorization_valid_from: None,
        authorization_valid_until: None,
        source_id: Some("unit-test-store".into()),
    }
}

#[test]
fn trust_requires_a_resolution_and_does_not_infer_identity_from_embedded_keys() {
    let subject = subject();
    let result =
        evaluate_signer_trust(&subject, None, TrustPurpose::Signer, &TrustEvaluationContext::default())
            .unwrap();

    assert_eq!(result.status, TrustEvaluationStatus::Unknown);
    assert!(!result.identity_trusted);
    assert!(!result.key_set_matched);
    assert!(result.reason_codes.contains(&TrustReasonCode::ProviderNotFound));
}

#[test]
fn trusted_identity_requires_exact_complete_key_set_and_authorized_purpose() {
    let subject = subject();
    let resolution = resolution(&subject);
    let result = evaluate_signer_trust(
        &subject,
        Some(&resolution),
        TrustPurpose::Signer,
        &TrustEvaluationContext::default(),
    )
    .unwrap();

    assert_eq!(result.status, TrustEvaluationStatus::Trusted);
    assert!(result.identity_trusted);
    assert!(result.authorized);
    assert!(result.key_set_matched);
    assert_eq!(result.key_statuses.len(), 1);

    let unauthorized = evaluate_signer_trust(
        &subject,
        Some(&resolution),
        TrustPurpose::PolicyIssuer,
        &TrustEvaluationContext::default(),
    )
    .unwrap();
    assert_eq!(unauthorized.status, TrustEvaluationStatus::Untrusted);
    assert!(!unauthorized.authorized);
    assert!(unauthorized.reason_codes.contains(&TrustReasonCode::PurposeNotAuthorized));
}

#[test]
fn key_substitution_and_identity_status_fail_closed() {
    let subject = subject();
    let mut substituted = resolution(&subject);
    substituted.keys[0].public_key = bytes_to_base64(&[0x33; 32]);
    let result = evaluate_signer_trust(
        &subject,
        Some(&substituted),
        TrustPurpose::Signer,
        &TrustEvaluationContext::default(),
    )
    .unwrap();
    assert_eq!(result.status, TrustEvaluationStatus::Untrusted);
    assert!(!result.key_set_matched);
    assert!(result.reason_codes.contains(&TrustReasonCode::KeySetMismatch));

    let mut unknown_identity = resolution(&subject);
    unknown_identity.identity_status = IdentityTrustStatus::Unknown;
    let result = evaluate_signer_trust(
        &subject,
        Some(&unknown_identity),
        TrustPurpose::Signer,
        &TrustEvaluationContext::default(),
    )
    .unwrap();
    assert_eq!(result.status, TrustEvaluationStatus::Unknown);
}

#[test]
fn retired_key_with_historical_asserted_time_requires_external_time_evidence() {
    let subject = subject();
    let mut retired = resolution(&subject);
    retired.keys[0].status = TrustedKeyStatus::Retired;
    retired.keys[0].retired_at = Some("2027-01-03T00:00:00.000Z".into());

    let context = TrustEvaluationContext {
        signed_at: Some("2027-01-02T00:00:00.000Z".into()),
        verification_time: Some("2027-01-04T00:00:00.000Z".into()),
    };
    let without_evidence =
        evaluate_signer_trust(&subject, Some(&retired), TrustPurpose::Signer, &context).unwrap();
    assert_eq!(without_evidence.status, TrustEvaluationStatus::Unknown);
    assert!(without_evidence.time_evidence_required);

    assert_eq!(without_evidence.reason_codes.last(), Some(&TrustReasonCode::SigningTimeNotAttested));
}

#[test]
fn malformed_provider_resolution_is_unknown_not_trusted() {
    let subject = subject();
    let mut malformed = resolution(&subject);
    malformed.source_id = Some("x".repeat(129));
    let result = evaluate_signer_trust(
        &subject,
        Some(&malformed),
        TrustPurpose::Signer,
        &TrustEvaluationContext::default(),
    )
    .unwrap();
    assert_eq!(result.status, TrustEvaluationStatus::Unknown);
    assert!(result.reason_codes.contains(&TrustReasonCode::ProviderResponseInvalid));
}

#[test]
fn independent_trusted_time_resolves_historical_retirement_boundary() {
    use majik_signature::core::trust::evaluate_signer_trust_with_trusted_time;

    let subject = subject();
    let mut retired = resolution(&subject);
    retired.keys[0].status = TrustedKeyStatus::Retired;
    retired.keys[0].retired_at = Some("2027-01-03T00:00:00.000Z".into());

    let context = TrustEvaluationContext {
        signed_at: Some("2027-01-02T00:00:00.000Z".into()),
        verification_time: Some("2027-01-04T00:00:00.000Z".into()),
    };
    let without_evidence =
        evaluate_signer_trust(&subject, Some(&retired), TrustPurpose::Signer, &context).unwrap();
    assert_eq!(without_evidence.status, TrustEvaluationStatus::Unknown);
    assert!(without_evidence.time_evidence_required);

    let with_evidence = evaluate_signer_trust_with_trusted_time(
        &subject,
        Some(&retired),
        TrustPurpose::Signer,
        &context,
        "2027-01-02T00:00:05.000Z",
    )
    .unwrap();
    assert_eq!(with_evidence.status, TrustEvaluationStatus::Trusted);
    assert!(!with_evidence.time_evidence_required);
    assert_eq!(with_evidence.time_evidence_timestamp.as_deref(), Some("2027-01-02T00:00:05.000Z"));
}
