use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions};
use majik_signature::bytes_to_base64;
use majik_signature::protocol::v3::envelope::MajikSignatureEnvelopeV3;
use majik_signature::{
    EnvelopeAlgorithmRuleV3, EnvelopePolicyV3, EnvelopeQuorumV3, EnvelopeSignerRuleV3, ExpectedSignerV3,
    HashAlgorithmId, MajikHash, MajikSignatureRecordV3, SignOptionsV3, SignerKeyEntryV3,
    VerifyEnvelopeOptionsV3,
};

const ISSUER_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const CO_SIGNER_MNEMONIC: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";

fn account(mnemonic: &str, passphrase: &str) -> MajikKey {
    MajikKey::create(
        mnemonic,
        passphrase,
        Some("V3 envelope verification fixture"),
        &MajikKeyCreateOptions { keys: vec![KeyId::Ed25519], ..Default::default() },
    )
    .unwrap()
}

fn expected(account: &MajikKey) -> ExpectedSignerV3 {
    ExpectedSignerV3 {
        signer_id: account.fingerprint().to_string(),
        keys: vec![SignerKeyEntryV3 {
            id: "classic:ed25519".into(),
            public_key: bytes_to_base64(&account.get_public_key(KeyId::Ed25519).unwrap()),
        }],
    }
}

fn policy(issuer: &MajikKey, co_signer: &MajikKey) -> EnvelopePolicyV3 {
    EnvelopePolicyV3 {
        version: 3,
        issuer_signer_id: issuer.fingerprint().to_string(),
        issuer_algorithms: vec!["classic:ed25519".into()],
        signers: EnvelopeSignerRuleV3::Allowlist {
            allowed_signers: vec![expected(issuer), expected(co_signer)],
        },
        algorithms: EnvelopeAlgorithmRuleV3::Issuer,
        required_signers: Some(vec![co_signer.fingerprint().to_string()]),
        quorum: Some(EnvelopeQuorumV3 { minimum_signers: 2 }),
    }
}

fn sign_options(policy_hash: MajikHash, previous: Option<MajikHash>) -> SignOptionsV3 {
    SignOptionsV3 {
        algorithms: Some(vec!["classic:ed25519".into()]),
        hash_algorithm: Some(HashAlgorithmId::Sha256),
        content_type: Some("application/octet-stream".into()),
        timestamp: Some("2027-01-02T00:00:00.000Z".into()),
        valid_until: None,
        policy_hash,
        version_chain_hash: None,
        session_context_hash: None,
        previous_signature_hash: previous,
    }
}

fn signed_envelope() -> (MajikSignatureEnvelopeV3, MajikKey, MajikKey, Vec<u8>) {
    let issuer = account(ISSUER_MNEMONIC, "VerifyIssuerPassphrase123!");
    let co_signer = account(CO_SIGNER_MNEMONIC, "VerifyCoSignerPassphrase123!");
    let content = b"V3 envelope trust boundary content".to_vec();
    let empty = MajikSignatureEnvelopeV3::empty(policy(&issuer, &co_signer)).unwrap();
    let policy_hash = empty.create_policy_hash(HashAlgorithmId::Sha256).unwrap();
    let issuer_record =
        MajikSignatureRecordV3::sign(&content, &issuer, &sign_options(policy_hash.clone(), None)).unwrap();
    let first = empty.with_signature(&issuer_record).unwrap();
    let co_record = MajikSignatureRecordV3::sign(
        &content,
        &co_signer,
        &sign_options(policy_hash, Some(issuer_record.hash_for_chain().unwrap())),
    )
    .unwrap();
    let envelope = first.with_signature(&co_record).unwrap();
    (envelope, issuer, co_signer, content)
}

#[test]
fn embedded_keys_verify_crypto_but_do_not_establish_default_trust() {
    let (envelope, _, _, content) = signed_envelope();
    let result =
        envelope.verify(&VerifyEnvelopeOptionsV3 { content: Some(content), ..Default::default() }).unwrap();

    assert!(result.cryptographically_valid);
    assert!(!result.trusted);
    assert!(!result.valid);
    assert_eq!(result.results.len(), 2);
    assert!(result.results.iter().all(|entry| entry.verification.valid));
    assert!(result.results.iter().all(|entry| !entry.trusted));
}

#[test]
fn caller_trusted_signers_satisfy_identity_policy_and_content_verification() {
    let (envelope, issuer, co_signer, content) = signed_envelope();
    let result = envelope
        .verify(&VerifyEnvelopeOptionsV3 {
            content: Some(content.clone()),
            expected_signers: vec![expected(&issuer), expected(&co_signer)],
            expected_policy_hash: Some(
                envelope.create_policy_hash(HashAlgorithmId::Sha256).unwrap().to_json(),
            ),
            ..Default::default()
        })
        .unwrap();

    assert!(result.valid);
    assert!(result.cryptographically_valid);
    assert!(result.content_verified);
    assert_eq!(result.verification_mode, "content");
    assert!(result.trusted);
    assert_eq!(result.policy_evaluation.verified_signer_count, 2);
    assert_eq!(result.policy_evaluation.trusted_signer_count, 2);
    assert_eq!(result.expected_policy_hash_matches, Some(true));
    assert_eq!(result.signing_order_integrity, Some(true));
}

#[test]
fn embedded_signer_opt_in_does_not_satisfy_trusted_required_signers_or_quorum() {
    let (envelope, _, _, content) = signed_envelope();
    let result = envelope
        .verify(&VerifyEnvelopeOptionsV3 {
            content: Some(content),
            allow_embedded_signers: true,
            ..Default::default()
        })
        .unwrap();

    assert!(result.cryptographically_valid);
    assert!(!result.policy_evaluation.trusted_satisfied);
    assert!(!result.valid);
}

#[test]
fn caller_expected_key_mismatch_does_not_change_embedded_cryptographic_result() {
    let (envelope, issuer, _, content) = signed_envelope();
    let mut wrong = expected(&issuer);
    wrong.keys[0].public_key = bytes_to_base64(&[0x44; 32]);
    let result = envelope
        .verify(&VerifyEnvelopeOptionsV3 {
            content: Some(content),
            expected_signers: vec![wrong],
            ..Default::default()
        })
        .unwrap();

    assert!(result.cryptographically_valid);
    assert!(!result.results[0].trusted);
    assert_eq!(result.results[0].key_source, majik_signature::SignerKeySourceV3::Embedded);
    assert!(!result.valid);
}

#[test]
fn require_sealed_and_expected_policy_hash_fail_closed() {
    let (envelope, issuer, co_signer, content) = signed_envelope();
    let expected_signers = vec![expected(&issuer), expected(&co_signer)];
    let required_seal = envelope
        .verify(&VerifyEnvelopeOptionsV3 {
            content: Some(content.clone()),
            expected_signers: expected_signers.clone(),
            require_sealed: true,
            ..Default::default()
        })
        .unwrap();
    assert!(!required_seal.valid);
    assert!(!required_seal.seal_integrity.valid);

    let wrong_policy = MajikHash::digest(b"wrong policy", HashAlgorithmId::Sha256).to_json();
    let pinned_mismatch = envelope
        .verify(&VerifyEnvelopeOptionsV3 {
            content: Some(content),
            expected_signers,
            expected_policy_hash: Some(wrong_policy),
            ..Default::default()
        })
        .unwrap();
    assert!(!pinned_mismatch.valid);
    assert_eq!(pinned_mismatch.expected_policy_hash_matches, Some(false));
}

#[test]
fn caller_trust_provider_resolves_signers_without_embedded_trust_opt_in() {
    use majik_signature::core::errors::MajikSignatureResult;
    use majik_signature::core::trust::{
        IdentityTrustStatus, TrustProvider, TrustProviderRequest, TrustPurpose, TrustedKeyResolution,
        TrustedKeyStatus, TrustedSignerResolution,
    };
    use std::sync::Arc;

    #[derive(Debug)]
    struct FixtureTrustProvider {
        signers: Vec<ExpectedSignerV3>,
    }
    impl TrustProvider for FixtureTrustProvider {
        fn resolve_signer(
            &self,
            request: &TrustProviderRequest,
        ) -> MajikSignatureResult<Option<TrustedSignerResolution>> {
            let Some(signer) = self.signers.iter().find(|entry| entry.signer_id == request.signer_id) else {
                return Ok(None);
            };
            Ok(Some(TrustedSignerResolution {
                signer_id: signer.signer_id.clone(),
                identity_status: IdentityTrustStatus::Trusted,
                authorized_purposes: vec![TrustPurpose::Signer],
                keys: signer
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
                source_id: Some("fixture-trust-store".into()),
            }))
        }
    }

    let (envelope, issuer, co_signer, content) = signed_envelope();
    let result = envelope
        .verify(&VerifyEnvelopeOptionsV3 {
            content: Some(content),
            trust_provider: Some(Arc::new(FixtureTrustProvider {
                signers: vec![expected(&issuer), expected(&co_signer)],
            })),
            ..Default::default()
        })
        .unwrap();

    assert!(result.valid);
    assert!(result.trusted);
    assert!(result
        .results
        .iter()
        .all(|entry| entry.trust_evaluation.status
            == majik_signature::core::trust::TrustEvaluationStatus::Trusted));
    assert!(result.results.iter().all(|entry| entry.trusted));
}

#[test]
fn caller_algorithm_policy_can_deny_a_valid_signature_without_granting_trust() {
    use majik_signature::core::algorithm_policy::{
        SignatureAlgorithmLifecycleStatus, SignatureAlgorithmPolicyProvider, SignatureAlgorithmPolicyRequest,
        SignatureAlgorithmPolicyResolution,
    };
    use majik_signature::core::errors::MajikSignatureResult;
    use std::sync::Arc;

    #[derive(Debug)]
    struct DisabledPolicy;
    impl SignatureAlgorithmPolicyProvider for DisabledPolicy {
        fn resolve_algorithm(
            &self,
            request: &SignatureAlgorithmPolicyRequest,
        ) -> MajikSignatureResult<Option<SignatureAlgorithmPolicyResolution>> {
            Ok(Some(SignatureAlgorithmPolicyResolution {
                algorithm: request.algorithm.clone(),
                status: SignatureAlgorithmLifecycleStatus::Disabled,
                source_id: Some("deployment-policy".into()),
                reason: Some("Temporarily disabled".into()),
            }))
        }
    }

    let (envelope, issuer, co_signer, content) = signed_envelope();
    let result = envelope
        .verify(&VerifyEnvelopeOptionsV3 {
            content: Some(content),
            expected_signers: vec![expected(&issuer), expected(&co_signer)],
            algorithm_policy_provider: Some(Arc::new(DisabledPolicy)),
            ..Default::default()
        })
        .unwrap();

    assert!(!result.valid);
    assert!(!result.cryptographically_valid);
    assert!(result
        .results
        .iter()
        .all(|entry| entry.algorithm_policy.iter().all(|decision| !decision.allowed)));
}

#[test]
fn trust_provider_applies_the_sealer_purpose_to_envelope_seals() {
    use majik_signature::core::errors::MajikSignatureResult;
    use majik_signature::core::trust::{
        IdentityTrustStatus, TrustProvider, TrustProviderRequest, TrustPurpose, TrustedKeyResolution,
        TrustedKeyStatus, TrustedSignerResolution,
    };
    use std::sync::Arc;

    #[derive(Debug)]
    struct SealerOnlyProvider {
        signer: ExpectedSignerV3,
    }
    impl TrustProvider for SealerOnlyProvider {
        fn resolve_signer(
            &self,
            request: &TrustProviderRequest,
        ) -> MajikSignatureResult<Option<TrustedSignerResolution>> {
            if request.purpose != TrustPurpose::Sealer || request.signer_id != self.signer.signer_id {
                return Ok(None);
            }
            Ok(Some(TrustedSignerResolution {
                signer_id: self.signer.signer_id.clone(),
                identity_status: IdentityTrustStatus::Trusted,
                authorized_purposes: vec![TrustPurpose::Sealer],
                keys: self
                    .signer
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
                source_id: Some("sealer-trust-store".into()),
            }))
        }
    }

    let (envelope, issuer, co_signer, _) = signed_envelope();
    let sealed = envelope
        .with_seal(
            &issuer,
            &majik_signature::SealOptionsV3 {
                timestamp: Some("2027-01-02T00:00:00.000Z".into()),
                hash_algorithm: Some(HashAlgorithmId::Sha3_512),
                ..Default::default()
            },
        )
        .unwrap();
    let result = sealed
        .verify(&VerifyEnvelopeOptionsV3 {
            expected_signers: vec![expected(&issuer), expected(&co_signer)],
            trust_provider: Some(Arc::new(SealerOnlyProvider { signer: expected(&issuer) })),
            require_trusted_sealer: true,
            ..Default::default()
        })
        .unwrap();

    assert!(result.seal_integrity.cryptographically_valid);
    assert!(result.seal_integrity.trusted);
    assert!(result
        .sealer_trust_evaluation
        .as_ref()
        .is_some_and(|entry| entry.status == majik_signature::core::trust::TrustEvaluationStatus::Trusted));
}

/// Caller-owned trust source for both envelope signers and its TSA.
#[derive(Debug)]
struct HistoricalTrustProvider {
    issuer: ExpectedSignerV3,
    co_signer: ExpectedSignerV3,
    tsa: ExpectedSignerV3,
}

impl majik_signature::core::trust::TrustProvider for HistoricalTrustProvider {
    fn resolve_signer(
        &self,
        request: &majik_signature::core::trust::TrustProviderRequest,
    ) -> majik_signature::MajikSignatureResult<Option<majik_signature::core::trust::TrustedSignerResolution>>
    {
        let (subject, purposes, status, retired_at) = match request.purpose {
            majik_signature::core::trust::TrustPurpose::TimestampAuthority
                if request.signer_id == self.tsa.signer_id =>
            {
                (
                    &self.tsa,
                    vec![majik_signature::core::trust::TrustPurpose::TimestampAuthority],
                    majik_signature::core::trust::TrustedKeyStatus::Active,
                    None,
                )
            }
            majik_signature::core::trust::TrustPurpose::Signer
                if request.signer_id == self.issuer.signer_id =>
            {
                (
                    &self.issuer,
                    vec![majik_signature::core::trust::TrustPurpose::Signer],
                    majik_signature::core::trust::TrustedKeyStatus::Active,
                    None,
                )
            }
            majik_signature::core::trust::TrustPurpose::Signer
                if request.signer_id == self.co_signer.signer_id =>
            {
                (
                    &self.co_signer,
                    vec![majik_signature::core::trust::TrustPurpose::Signer],
                    majik_signature::core::trust::TrustedKeyStatus::Retired,
                    Some("2027-01-03T00:00:00.000Z".to_string()),
                )
            }
            _ => return Ok(None),
        };
        Ok(Some(majik_signature::core::trust::TrustedSignerResolution {
            signer_id: subject.signer_id.clone(),
            identity_status: majik_signature::core::trust::IdentityTrustStatus::Trusted,
            authorized_purposes: purposes,
            keys: subject
                .keys
                .iter()
                .map(|key| majik_signature::core::trust::TrustedKeyResolution {
                    id: key.id.clone(),
                    public_key: key.public_key.clone(),
                    status,
                    valid_from: None,
                    valid_until: None,
                    retired_at: retired_at.clone(),
                    revoked_at: None,
                })
                .collect(),
            authorization_valid_from: None,
            authorization_valid_until: None,
            source_id: Some("historical-envelope-test-provider".into()),
        }))
    }
}

fn timestamped_envelope(
    scope: majik_signature::TSADigestScopeV3,
) -> (MajikSignatureEnvelopeV3, MajikKey, MajikKey, MajikKey, Vec<u8>) {
    let (original, issuer, co_signer, content) = signed_envelope();
    let tsa_key = account(
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
        "EnvelopeTsaPassphrase123!",
    );
    let empty = MajikSignatureEnvelopeV3::empty(original.policy()).unwrap();
    let mut stamped = empty;
    for (index, record) in original.signatures().iter().enumerate() {
        let request = record.build_tsa_request(scope, HashAlgorithmId::Sha256).unwrap();
        let token = majik_signature::MajikTimestampV3::sign(
            &request,
            &tsa_key,
            "envelope-timestamp-authority",
            &majik_signature::SignTSAOptionsV3 {
                timestamp: Some("2027-01-02T00:00:10.000Z".into()),
                id: Some(format!("envelope-timestamp-{index}")),
                accuracy_ms: Some(100),
                policy_id: Some("historical-verification".into()),
                algorithms: Some(vec!["classic:ed25519".into()]),
                hash_algorithm: Some(HashAlgorithmId::Sha256),
                ..Default::default()
            },
        )
        .unwrap();
        let attached = record
            .with_tsa(
                token,
                &majik_signature::TSAVerificationOptionsV3 {
                    expected_tsa: Some(expected(&tsa_key)),
                    expected_request: Some(request),
                    now: Some("2027-01-04T00:00:00.000Z".parse().unwrap()),
                    ..Default::default()
                },
            )
            .unwrap();
        stamped = stamped.with_signature(&attached).unwrap();
    }
    (stamped, issuer, co_signer, tsa_key, content)
}

#[test]
fn trusted_signature_scope_timestamp_supplies_historical_time_for_retired_key() {
    use std::sync::Arc;
    let (envelope, issuer, co_signer, tsa, content) =
        timestamped_envelope(majik_signature::TSADigestScopeV3::Signature);
    let provider = HistoricalTrustProvider {
        issuer: expected(&issuer),
        co_signer: expected(&co_signer),
        tsa: expected(&tsa),
    };
    let result = envelope
        .verify(&VerifyEnvelopeOptionsV3 {
            content: Some(content),
            trust_provider: Some(Arc::new(provider)),
            require_trusted_timestamps: true,
            now: Some("2027-01-04T00:00:00.000Z".parse().unwrap()),
            ..Default::default()
        })
        .unwrap();

    assert!(result.valid, "{:?}", result.reason);
    assert!(result.cryptographically_valid);
    assert!(result.timestamp_trust_satisfied);
    assert_eq!(result.timestamp_count, 2);
    assert_eq!(result.trusted_timestamp_count, 2);
    let co_signer_id = co_signer.fingerprint().to_string();
    let retired = result
        .results
        .iter()
        .find(|entry| entry.verification.signer_id.as_deref() == Some(co_signer_id.as_str()))
        .unwrap();
    assert_eq!(retired.trust_evaluation.status, majik_signature::core::trust::TrustEvaluationStatus::Trusted);
    assert_eq!(retired.trust_evaluation.time_evidence_timestamp.as_deref(), Some("2027-01-02T00:00:10.000Z"),);
}

#[test]
fn trusted_content_scope_timestamp_does_not_attest_signature_creation_time() {
    use std::sync::Arc;
    let (envelope, issuer, co_signer, tsa, content) =
        timestamped_envelope(majik_signature::TSADigestScopeV3::Content);
    let provider = HistoricalTrustProvider {
        issuer: expected(&issuer),
        co_signer: expected(&co_signer),
        tsa: expected(&tsa),
    };
    let result = envelope
        .verify(&VerifyEnvelopeOptionsV3 {
            content: Some(content),
            trust_provider: Some(Arc::new(provider)),
            require_trusted_timestamps: true,
            now: Some("2027-01-04T00:00:00.000Z".parse().unwrap()),
            ..Default::default()
        })
        .unwrap();

    assert!(!result.valid);
    assert!(result.cryptographically_valid);
    let co_signer_id = co_signer.fingerprint().to_string();
    let retired = result
        .results
        .iter()
        .find(|entry| entry.verification.signer_id.as_deref() == Some(co_signer_id.as_str()))
        .unwrap();
    assert_eq!(retired.trust_evaluation.status, majik_signature::core::trust::TrustEvaluationStatus::Unknown);
    assert!(retired.trust_evaluation.time_evidence_required);
    assert_eq!(retired.trust_evaluation.time_evidence_timestamp, None);
}
