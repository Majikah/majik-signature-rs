use majik_signature::core::cbor::deterministic::{
    decode_deterministic_cbor, DeterministicCborValue as Value,
};
use majik_signature::core::hash::bytes_to_base64;
use majik_signature::protocol::v3::policy::{
    assert_signer_authorized_v3, build_envelope_policy_payload_v3, canonicalize_envelope_policy_v3,
    evaluate_policy_requirements_v3, hash_envelope_policy_v3, PolicyEvaluationOptionsV3,
    MAJIK_ENVELOPE_POLICY_V3_DOMAIN,
};
use majik_signature::{
    EnvelopeAlgorithmRuleV3, EnvelopePolicyV3, EnvelopeQuorumV3, EnvelopeSignerRuleV3, ExpectedSignerV3,
    HashAlgorithmId, SignerKeyEntryV3,
};

fn signer(byte: u8) -> ExpectedSignerV3 {
    ExpectedSignerV3 {
        signer_id: bytes_to_base64(&[byte; 32]),
        keys: vec![SignerKeyEntryV3 {
            id: "classic:ed25519".into(),
            public_key: bytes_to_base64(&[byte.wrapping_add(1); 32]),
        }],
    }
}

fn policy() -> EnvelopePolicyV3 {
    let issuer = signer(0x11);
    let co_signer = signer(0x22);
    EnvelopePolicyV3 {
        version: 3,
        issuer_signer_id: issuer.signer_id.clone(),
        issuer_algorithms: vec!["classic:ed25519".into()],
        signers: EnvelopeSignerRuleV3::Allowlist { allowed_signers: vec![co_signer, issuer] },
        algorithms: EnvelopeAlgorithmRuleV3::Allowlist { allowed_algorithms: vec!["classic:ed25519".into()] },
        required_signers: Some(vec![bytes_to_base64(&[0x22; 32])]),
        quorum: Some(EnvelopeQuorumV3 { minimum_signers: 2 }),
    }
}

#[test]
fn policy_canonicalization_sorts_signers_keys_algorithms_and_required_identities() {
    let canonical = canonicalize_envelope_policy_v3(&policy()).unwrap();
    let EnvelopeSignerRuleV3::Allowlist { allowed_signers } = canonical.signers else {
        panic!("expected signer allowlist");
    };
    assert_eq!(
        allowed_signers.iter().map(|entry| entry.signer_id.as_str()).collect::<Vec<_>>(),
        vec![bytes_to_base64(&[0x11; 32]), bytes_to_base64(&[0x22; 32])]
    );
    assert_eq!(canonical.issuer_algorithms, vec!["classic:ed25519"]);
    assert_eq!(canonical.required_signers.unwrap(), vec![bytes_to_base64(&[0x22; 32])]);
}

#[test]
fn policy_commitment_uses_the_typescript_domain_and_deterministic_cbor_shape() {
    let policy = policy();
    let payload = build_envelope_policy_payload_v3(&policy).unwrap();
    assert!(payload.starts_with(MAJIK_ENVELOPE_POLICY_V3_DOMAIN.as_bytes()));

    let body = &payload[MAJIK_ENVELOPE_POLICY_V3_DOMAIN.len()..];
    let Value::Map(top) = decode_deterministic_cbor(body).unwrap() else {
        panic!("policy payload must be a CBOR map");
    };
    assert!(top.iter().any(|(key, value)| key == "v" && *value == Value::Integer(3)));
    let policy_value = top.iter().find(|(key, _)| key == "policy").unwrap();
    let Value::Map(policy_fields) = &policy_value.1 else {
        panic!("policy property must be a CBOR map");
    };
    let issuer = policy_fields.iter().find(|(key, _)| key == "issuerSignerId").unwrap();
    assert_eq!(issuer.1, Value::Text(bytes_to_base64(&[0x11; 32])));
}

#[test]
fn policy_hash_is_independent_of_noncanonical_input_order() {
    let first = policy();
    let mut second = policy();
    if let EnvelopeSignerRuleV3::Allowlist { allowed_signers } = &mut second.signers {
        allowed_signers.reverse();
        allowed_signers[0].keys.reverse();
    }
    second.issuer_algorithms.reverse();
    if let EnvelopeAlgorithmRuleV3::Allowlist { allowed_algorithms } = &mut second.algorithms {
        allowed_algorithms.reverse();
    }
    second.required_signers.as_mut().unwrap().reverse();

    let left = hash_envelope_policy_v3(&first, HashAlgorithmId::Sha256).unwrap();
    let right = hash_envelope_policy_v3(&second, HashAlgorithmId::Sha256).unwrap();
    assert!(left.equals(&right));
}

#[test]
fn policy_rejects_duplicate_algorithms_signers_and_required_identities() {
    let mut duplicate_algorithm = policy();
    duplicate_algorithm.issuer_algorithms.push("classic:ed25519".into());
    assert!(canonicalize_envelope_policy_v3(&duplicate_algorithm).is_err());

    let mut duplicate_signer = policy();
    if let EnvelopeSignerRuleV3::Allowlist { allowed_signers } = &mut duplicate_signer.signers {
        allowed_signers.push(allowed_signers[0].clone());
    }
    assert!(canonicalize_envelope_policy_v3(&duplicate_signer).is_err());

    let mut duplicate_required = policy();
    duplicate_required.required_signers =
        Some(vec![bytes_to_base64(&[0x22; 32]), bytes_to_base64(&[0x22; 32])]);
    assert!(canonicalize_envelope_policy_v3(&duplicate_required).is_err());
}

#[test]
fn policy_rejects_missing_issuer_or_required_signer_and_invalid_quorum() {
    let mut missing_issuer = policy();
    if let EnvelopeSignerRuleV3::Allowlist { allowed_signers } = &mut missing_issuer.signers {
        allowed_signers.retain(|entry| entry.signer_id != bytes_to_base64(&[0x11; 32]));
    }
    assert!(canonicalize_envelope_policy_v3(&missing_issuer).is_err());

    let mut missing_required = policy();
    missing_required.required_signers = Some(vec![bytes_to_base64(&[0x33; 32])]);
    assert!(canonicalize_envelope_policy_v3(&missing_required).is_err());

    let mut excessive_quorum = policy();
    excessive_quorum.quorum = Some(EnvelopeQuorumV3 { minimum_signers: 3 });
    assert!(canonicalize_envelope_policy_v3(&excessive_quorum).is_err());

    let mut invalid_quorum = policy();
    invalid_quorum.quorum = Some(EnvelopeQuorumV3 { minimum_signers: 0 });
    assert!(canonicalize_envelope_policy_v3(&invalid_quorum).is_err());
}

#[test]
fn signer_authorization_requires_exact_allowlisted_identity_and_key_set() {
    let policy = canonicalize_envelope_policy_v3(&policy()).unwrap();
    let co_signer = signer(0x22);
    assert_signer_authorized_v3(&policy, &co_signer, &["classic:ed25519".into()]).unwrap();

    let wrong_key = ExpectedSignerV3 {
        signer_id: co_signer.signer_id.clone(),
        keys: vec![SignerKeyEntryV3 {
            id: "classic:ed25519".into(),
            public_key: bytes_to_base64(&[0xaa; 32]),
        }],
    };
    assert!(assert_signer_authorized_v3(&policy, &wrong_key, &["classic:ed25519".into()]).is_err());

    let wrong_alg = vec!["pq:ml-dsa-65".into()];
    assert!(assert_signer_authorized_v3(&policy, &co_signer, &wrong_alg).is_err());
}

#[test]
fn policy_evaluation_counts_distinct_verified_and_trusted_signer_identities() {
    let policy = canonicalize_envelope_policy_v3(&policy()).unwrap();
    let issuer = bytes_to_base64(&[0x11; 32]);
    let co_signer = bytes_to_base64(&[0x22; 32]);
    let verified = vec![issuer.clone(), co_signer.clone(), co_signer.clone()];
    let trusted = vec![issuer.clone()];

    let result =
        evaluate_policy_requirements_v3(&policy, &verified, &trusted, &PolicyEvaluationOptionsV3::default())
            .unwrap();

    assert!(result.satisfied);
    assert!(!result.trusted_satisfied);
    assert_eq!(result.verified_signer_count, 2);
    assert_eq!(result.trusted_signer_count, 1);
    assert!(result.quorum_satisfied);
    assert!(!result.trusted_quorum_satisfied);
    assert!(result.missing_trusted_required_signers.contains(&co_signer));
}

#[test]
fn policy_evaluation_rejects_trusted_signers_not_in_verified_identity_set() {
    let policy = canonicalize_envelope_policy_v3(&policy()).unwrap();
    let verified = vec![bytes_to_base64(&[0x11; 32])];
    let trusted = vec![bytes_to_base64(&[0x22; 32])];
    assert!(evaluate_policy_requirements_v3(
        &policy,
        &verified,
        &trusted,
        &PolicyEvaluationOptionsV3::default(),
    )
    .is_err());
}
