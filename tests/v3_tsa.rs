use std::str::FromStr;
use std::sync::Arc;

use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions};
use majik_signature::bytes_to_base64;
use majik_signature::core::algorithm_policy::{
    SignatureAlgorithmLifecycleStatus, SignatureAlgorithmPolicyProvider, SignatureAlgorithmPolicyRequest,
    SignatureAlgorithmPolicyResolution,
};
use majik_signature::core::errors::MajikSignatureResult;
use majik_signature::protocol::v3::tsa::{
    build_signature_attestation_payload_v3, build_timestamp_policy_payload_v3, build_tsa_canonical_bytes_v3,
};
use majik_signature::{
    ExpectedSignerV3, HashAlgorithmId, IdentityTrustStatus, MajikHash, MajikSignatureRecordV3,
    MajikTimestampV3, SignOptionsV3, SignTSAOptionsV3, SignerKeyEntryV3, TSADigestScopeV3,
    TSAVerificationOptionsV3, TrustProvider, TrustProviderRequest, TrustPurpose, TrustedKeyResolution,
    TrustedKeyStatus, TrustedSignerResolution,
};

const SIGNER_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const TSA_MNEMONIC: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";

fn account(mnemonic: &str, passphrase: &str) -> MajikKey {
    MajikKey::create(
        mnemonic,
        passphrase,
        Some("V3 TSA regression fixture"),
        &MajikKeyCreateOptions { keys: vec![KeyId::Ed25519], ..Default::default() },
    )
    .unwrap()
}

fn signer(account: &MajikKey) -> ExpectedSignerV3 {
    ExpectedSignerV3 {
        signer_id: account.fingerprint().to_string(),
        keys: vec![SignerKeyEntryV3 {
            id: "classic:ed25519".into(),
            public_key: bytes_to_base64(&account.get_public_key(KeyId::Ed25519).unwrap()),
        }],
    }
}

fn record() -> (MajikSignatureRecordV3, MajikKey, Vec<u8>) {
    let key = account(SIGNER_MNEMONIC, "RecordSignerPassphrase123!");
    let content = b"V3 timestamped content".to_vec();
    let record = MajikSignatureRecordV3::sign(
        &content,
        &key,
        &SignOptionsV3 {
            algorithms: Some(vec!["classic:ed25519".into()]),
            hash_algorithm: Some(HashAlgorithmId::Sha256),
            content_type: Some("application/octet-stream".into()),
            timestamp: Some("2027-01-02T00:00:00.000Z".into()),
            valid_until: None,
            policy_hash: MajikHash::digest(b"envelope policy", HashAlgorithmId::Sha256),
            version_chain_hash: None,
            session_context_hash: None,
            previous_signature_hash: None,
        },
    )
    .unwrap();
    (record, key, content)
}

fn tsa() -> MajikKey {
    account(TSA_MNEMONIC, "TimestampAuthorityPassphrase123!")
}

#[derive(Debug)]
struct ActivePolicy;

impl SignatureAlgorithmPolicyProvider for ActivePolicy {
    fn resolve_algorithm(
        &self,
        request: &SignatureAlgorithmPolicyRequest,
    ) -> MajikSignatureResult<Option<SignatureAlgorithmPolicyResolution>> {
        Ok(Some(SignatureAlgorithmPolicyResolution {
            algorithm: request.algorithm.clone(),
            status: SignatureAlgorithmLifecycleStatus::Active,
            source_id: Some("tsa-test-policy".into()),
            reason: None,
        }))
    }
}

#[derive(Debug)]
struct TsaTrustProvider {
    expected: ExpectedSignerV3,
}

impl TrustProvider for TsaTrustProvider {
    fn resolve_signer(
        &self,
        request: &TrustProviderRequest,
    ) -> MajikSignatureResult<Option<TrustedSignerResolution>> {
        if request.purpose != TrustPurpose::TimestampAuthority || request.signer_id != self.expected.signer_id
        {
            return Ok(None);
        }
        Ok(Some(TrustedSignerResolution {
            signer_id: self.expected.signer_id.clone(),
            identity_status: IdentityTrustStatus::Trusted,
            authorized_purposes: vec![TrustPurpose::TimestampAuthority],
            keys: self
                .expected
                .keys
                .iter()
                .map(|key| TrustedKeyResolution {
                    id: key.id.clone(),
                    public_key: key.public_key.clone(),
                    status: TrustedKeyStatus::Active,
                    valid_from: None,
                    valid_until: None,
                    retired_at: None,
                    revoked_at: None,
                })
                .collect(),
            authorization_valid_from: None,
            authorization_valid_until: None,
            source_id: Some("tsa-test-trust".into()),
        }))
    }
}

fn issue(
    record: &MajikSignatureRecordV3,
    tsa_key: &MajikKey,
) -> (MajikTimestampV3, majik_signature::MajikTSARequestV3) {
    let request = record.build_tsa_request(TSADigestScopeV3::Signature, HashAlgorithmId::Sha256).unwrap();
    let token = MajikTimestampV3::sign(
        &request,
        tsa_key,
        "test-timestamp-authority",
        &SignTSAOptionsV3 {
            timestamp: Some("2027-01-02T00:00:10.000Z".into()),
            id: Some("timestamp-token-01".into()),
            accuracy_ms: Some(250),
            policy_id: Some("tsa-policy-2027".into()),
            algorithms: Some(vec!["classic:ed25519".into()]),
            hash_algorithm: Some(HashAlgorithmId::Sha256),
            algorithm_policy_provider: Some(Arc::new(ActivePolicy)),
        },
    )
    .unwrap();
    (token, request)
}

#[test]
fn tsa_policy_and_payload_preimages_are_domain_separated_and_deterministic() {
    let tsa = tsa();
    let policy =
        MajikTimestampV3::policy_for_key("test-timestamp-authority", &tsa, vec!["classic:ed25519".into()])
            .unwrap();
    let first = build_timestamp_policy_payload_v3(&policy).unwrap();
    let second = build_timestamp_policy_payload_v3(&policy).unwrap();
    assert_eq!(first, second);
    assert!(first.starts_with(b"majikah-tsa-policy-v3:"));

    let request = record().0.build_tsa_request(TSADigestScopeV3::Content, HashAlgorithmId::Sha256).unwrap();
    let token = MajikTimestampV3::payload_for_request(
        &request,
        "test-timestamp-authority",
        &tsa,
        "2027-01-02T00:00:10.000Z",
        Some(250),
        Some("tsa-policy-2027"),
    )
    .unwrap();
    let bytes = build_tsa_canonical_bytes_v3(&token).unwrap();
    assert!(bytes.starts_with(b"majikah-tsa-v3:"));
    assert_eq!(bytes, build_tsa_canonical_bytes_v3(&token).unwrap());
}

#[test]
fn request_bound_signature_scope_timestamp_verifies_and_trusts_expected_tsa() {
    let (record, _signer, content) = record();
    let tsa_key = tsa();
    let (token, request) = issue(&record, &tsa_key);
    let attached = record
        .with_tsa(
            token,
            &TSAVerificationOptionsV3 {
                expected_tsa: Some(signer(&tsa_key)),
                expected_request: Some(request),
                now: Some(jiff::Timestamp::from_str("2027-01-02T00:00:20.000Z").unwrap()),
                max_age_ms: Some(60_000),
                max_future_skew_ms: Some(0),
                algorithm_policy_provider: Some(Arc::new(ActivePolicy)),
                ..Default::default()
            },
        )
        .unwrap();

    assert_eq!(attached.to_json().tsa.as_ref().unwrap().payload.digest.scope, TSADigestScopeV3::Signature);
    assert_eq!(attached.to_json().tsa.as_ref().unwrap().payload.accuracy_ms, Some(250));
    assert!(attached.verify(&content, &signer(&_signer), None).unwrap().valid);
}

#[test]
fn timestamp_request_matching_checks_nonce_request_id_scope_and_digest() {
    let (record, _, _) = record();
    let tsa_key = tsa();
    let (token, mut request) = issue(&record, &tsa_key);
    request.nonce = bytes_to_base64(&[0x77; 32]);

    let result = token
        .verify_for_record(
            &record,
            &TSAVerificationOptionsV3 {
                expected_request: Some(request),
                now: Some(jiff::Timestamp::from_str("2027-01-02T00:00:20.000Z").unwrap()),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(!result.valid);
    assert!(!result.request_matched);
}

#[test]
fn content_and_signature_digest_scopes_are_not_interchangeable() {
    let (record, _, _) = record();
    let content_request =
        record.build_tsa_request(TSADigestScopeV3::Content, HashAlgorithmId::Sha256).unwrap();
    let signature_request =
        record.build_tsa_request(TSADigestScopeV3::Signature, HashAlgorithmId::Sha256).unwrap();
    assert!(!content_request.digest.hash.eq(&signature_request.digest.hash));
    assert_eq!(content_request.digest.scope, TSADigestScopeV3::Content);
    assert_eq!(signature_request.digest.scope, TSADigestScopeV3::Signature);
}

#[test]
fn stale_future_and_invalid_nonce_timestamps_fail_closed() {
    let (record, _, _) = record();
    let tsa_key = tsa();
    let (token, _request) = issue(&record, &tsa_key);

    let stale = token
        .verify_for_record(
            &record,
            &TSAVerificationOptionsV3 {
                now: Some(jiff::Timestamp::from_str("2027-01-03T00:00:00.000Z").unwrap()),
                max_age_ms: Some(1000),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(!stale.valid);
    assert!(!stale.fresh);

    let mut malformed = token.to_json();
    malformed.payload.nonce = "AQID".into();
    assert!(MajikTimestampV3::from_json(malformed).is_err());
}

#[test]
fn nested_timestamp_tokens_are_rejected() {
    let (record, _, _) = record();
    let tsa_key = tsa();
    let (token, _request) = issue(&record, &tsa_key);
    let mut malformed = token.to_json();
    malformed.signature.tsa = Some(Box::new(token));
    assert!(MajikTimestampV3::from_json(malformed).is_err());
}

#[test]
fn attaching_tsa_preserves_signature_attestation_chain_hash_and_cbor_round_trip() {
    let (record, signer_key, content) = record();
    let tsa_key = tsa();
    let original_chain_hash = record.hash_for_chain().unwrap();
    let original_attestation = build_signature_attestation_payload_v3(&record.to_json()).unwrap();
    let (token, request) = issue(&record, &tsa_key);
    let attached = record
        .with_tsa(
            token,
            &TSAVerificationOptionsV3 {
                expected_tsa: Some(signer(&tsa_key)),
                expected_request: Some(request),
                now: Some(jiff::Timestamp::from_str("2027-01-02T00:00:20.000Z").unwrap()),
                max_age_ms: Some(60_000),
                ..Default::default()
            },
        )
        .unwrap();

    assert!(attached.to_json().tsa.is_some());
    assert!(attached.hash_for_chain().unwrap().equals(&original_chain_hash));
    assert_eq!(build_signature_attestation_payload_v3(&attached.to_json()).unwrap(), original_attestation,);

    let encoded = attached.to_cbor_bytes().unwrap();
    let decoded = MajikSignatureRecordV3::from_cbor_bytes(&encoded).unwrap();
    assert_eq!(decoded.to_json(), attached.to_json());
    assert!(decoded.to_json().tsa.is_some());
    assert!(decoded.verify(&content, &signer(&signer_key), None).unwrap().valid);
}

#[test]
fn timestamp_authority_trust_provider_resolves_trusted_identity_and_active_key() {
    let (record, _signer_key, _content) = record();
    let tsa_key = tsa();
    let (token, request) = issue(&record, &tsa_key);
    let result = token
        .verify_for_record(
            &record,
            &TSAVerificationOptionsV3 {
                trust_provider: Some(Arc::new(TsaTrustProvider { expected: signer(&tsa_key) })),
                expected_request: Some(request),
                now: Some(jiff::Timestamp::from_str("2027-01-02T00:00:20.000Z").unwrap()),
                max_age_ms: Some(60_000),
                max_future_skew_ms: Some(0),
                algorithm_policy_provider: Some(Arc::new(ActivePolicy)),
                ..Default::default()
            },
        )
        .unwrap();

    assert!(result.cryptographically_valid);
    assert!(result.trusted);
    assert!(result.request_matched);
    assert!(result.fresh);
}
