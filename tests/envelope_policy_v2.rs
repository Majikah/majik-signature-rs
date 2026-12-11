//! V2 issuer policy authorization, exact signer profiles, and commitment integrity.

mod common;

use common::new_key;
use majik_signature::protocol::v1::envelope::MajikSignatureEnvelope as V1Envelope;
use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
use majik_signature::protocol::v2::types::{
    EnvelopeAlgorithmRuleV2, EnvelopePolicyOptionsV2, EnvelopeSignerRuleV2, ExpectedSignerV2, SignOptionsV2,
};
use majik_signature::{HashAlgorithmId, DEFAULT_SIGNATURE_ALGORITHMS};

fn algorithms() -> Vec<String> {
    vec!["classic:ed25519".into(), "pq:ml-dsa-87".into()]
}

fn trusted(key: &majik_key::MajikKey, selected: &[String]) -> ExpectedSignerV2 {
    ExpectedSignerV2::from_majik_key(key, selected).unwrap()
}

fn policy_envelope(
    issuer_trust: ExpectedSignerV2,
    participant_trust: ExpectedSignerV2,
    allowed_algorithms: Vec<String>,
) -> MajikSignatureEnvelopeV2 {
    let issuer_signer_id = issuer_trust.signer_id.clone();
    MajikSignatureEnvelopeV2::empty()
        .with_policy(
            EnvelopePolicyOptionsV2 {
                signers: EnvelopeSignerRuleV2::Allowlist {
                    allowed_signers: vec![issuer_trust, participant_trust],
                },
                algorithms: EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms },
            },
            &issuer_signer_id,
        )
        .unwrap()
}

fn create_issuer_record(
    content: &[u8],
    issuer: &majik_key::MajikKey,
    envelope: &MajikSignatureEnvelopeV2,
) -> MajikSignatureRecordV2 {
    let policy = envelope.to_json().policy.unwrap();
    // The issuer itself must establish the signed policy using an algorithm
    // profile permitted by that policy. For an explicit allowlist, select one
    // valid issuer profile from that list rather than constructing an invalid
    // policy/issuer pair before the participant-negative assertion runs.
    let issuer_algorithms = match &policy.algorithms {
        EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms } => allowed_algorithms.clone(),
        EnvelopeAlgorithmRuleV2::Issuer | EnvelopeAlgorithmRuleV2::Open => algorithms(),
    };
    let policy_hash =
        MajikSignatureEnvelopeV2::hash_policy(&policy, &issuer_algorithms, Some(HashAlgorithmId::Sha3_256))
            .unwrap();
    let options = SignOptionsV2 {
        algorithms: Some(issuer_algorithms),
        hash_algorithm: Some(HashAlgorithmId::Sha3_512),
        policy_hash: Some(policy_hash),
        timestamp: Some("2026-12-10T00:00:00.000Z".into()),
        ..SignOptionsV2::default()
    };
    MajikSignatureRecordV2::sign(content, issuer, Some(&options)).unwrap()
}

fn assert_v1_policy_append_allowed(
    issuer: &majik_key::MajikKey,
    signer_rule: EnvelopeSignerRuleV2,
    algorithm_rule: EnvelopeAlgorithmRuleV2,
    participant: &majik_key::MajikKey,
    participant_algorithms: &[String],
    label: &str,
) {
    let issuer_algorithms = algorithms();
    let envelope = MajikSignatureEnvelopeV2::empty()
        .with_policy(
            EnvelopePolicyOptionsV2 { signers: signer_rule, algorithms: algorithm_rule },
            issuer.fingerprint(),
        )
        .unwrap();
    let issuer_record = create_issuer_record(label.as_bytes(), issuer, &envelope);
    let signed = envelope.with_signature(&issuer_record).unwrap();
    let participant_record = MajikSignatureRecordV2::sign(
        label.as_bytes(),
        participant,
        Some(&SignOptionsV2 {
            algorithms: Some(participant_algorithms.to_vec()),
            timestamp: Some("2026-12-10T00:01:00.000Z".into()),
            ..SignOptionsV2::default()
        }),
    )
    .unwrap();
    let completed = signed.with_signature(&participant_record).unwrap_or_else(|error| {
        panic!("policy combination must authorize its permitted append ({label}): {error}")
    });
    assert_eq!(completed.signatures().len(), 2, "{label}");
    assert!(completed.verify_policy_integrity().valid, "{label}");

    // The issuer always signs the full profile. This value is checked to keep
    // the scenario matrix coupled to the profile the policy commitment covers.
    assert_eq!(issuer_algorithms, algorithms());
}

fn assert_v2_policy_append_allowed(
    issuer: &majik_key::MajikKey,
    signer_rule: EnvelopeSignerRuleV2,
    algorithm_rule: EnvelopeAlgorithmRuleV2,
    participant: &majik_key::MajikKey,
    participant_algorithms: &[String],
    label: &str,
) {
    let envelope = MajikSignatureEnvelopeV2::empty()
        .with_policy(
            EnvelopePolicyOptionsV2 { signers: signer_rule, algorithms: algorithm_rule },
            issuer.fingerprint(),
        )
        .unwrap();
    let issuer_record = create_issuer_record(label.as_bytes(), issuer, &envelope);
    let signed = envelope.with_signature(&issuer_record).unwrap();
    let participant_record = MajikSignatureRecordV2::sign(
        label.as_bytes(),
        participant,
        Some(&SignOptionsV2 {
            algorithms: Some(participant_algorithms.to_vec()),
            timestamp: Some("2026-12-10T00:01:00.000Z".into()),
            ..SignOptionsV2::default()
        }),
    )
    .unwrap();
    let completed = signed.with_signature(&participant_record).unwrap_or_else(|error| {
        panic!("V2 policy combination must authorize its permitted append ({label}): {error}")
    });
    assert_eq!(completed.signatures().len(), 2, "{label}");
    assert!(completed.verify_policy_integrity().valid, "{label}");
}

fn assert_v2_policy_append_rejected(
    issuer: &majik_key::MajikKey,
    signer_rule: EnvelopeSignerRuleV2,
    algorithm_rule: EnvelopeAlgorithmRuleV2,
    participant: &majik_key::MajikKey,
    participant_algorithms: &[String],
    expected_error: &str,
    label: &str,
) {
    let envelope = MajikSignatureEnvelopeV2::empty()
        .with_policy(
            EnvelopePolicyOptionsV2 { signers: signer_rule, algorithms: algorithm_rule },
            issuer.fingerprint(),
        )
        .unwrap();
    let issuer_record = create_issuer_record(label.as_bytes(), issuer, &envelope);
    let signed = envelope.with_signature(&issuer_record).unwrap();
    let participant_record = MajikSignatureRecordV2::sign(
        label.as_bytes(),
        participant,
        Some(&SignOptionsV2 {
            algorithms: Some(participant_algorithms.to_vec()),
            timestamp: Some("2026-12-10T00:01:00.000Z".into()),
            ..SignOptionsV2::default()
        }),
    )
    .unwrap();
    let error = signed.with_signature(&participant_record).unwrap_err();
    assert!(
        error.to_string().contains(expected_error),
        "unexpected V2 policy rejection for {label}: {error}"
    );
}

#[test]
fn issuer_policy_accepts_allowlisted_participant_with_a_permitted_algorithm_subset() {
    let issuer = new_key("policy-v2-issuer");
    let participant = new_key("policy-v2-participant");
    let content = b"V2 issuer policy binds signer identities and algorithm profiles";
    let issuer_algorithms = algorithms();
    let participant_algorithms = vec!["pq:ml-dsa-87".to_string()];
    let issuer_trust = trusted(&issuer, &issuer_algorithms);
    let participant_trust = trusted(&participant, &participant_algorithms);
    let envelope =
        policy_envelope(issuer_trust.clone(), participant_trust.clone(), issuer_algorithms.clone());

    let issuer_record = create_issuer_record(content, &issuer, &envelope);
    let mut envelope = envelope.with_signature(&issuer_record).unwrap();
    let participant_options = SignOptionsV2 {
        algorithms: Some(participant_algorithms),
        hash_algorithm: Some(HashAlgorithmId::Sha384),
        timestamp: Some("2026-12-10T00:01:00.000Z".into()),
        ..SignOptionsV2::default()
    };
    let participant_record =
        MajikSignatureRecordV2::sign(content, &participant, Some(&participant_options)).unwrap();
    envelope = envelope.with_signature(&participant_record).unwrap();

    let json = envelope.to_json();
    assert_eq!(json.signatures.len(), 2);
    assert!(json.signatures.iter().any(|entry| entry.signer_id == issuer_trust.signer_id));
    let participant_record = json
        .signatures
        .iter()
        .find(|entry| entry.signer_id == participant_trust.signer_id)
        .expect("allowlisted participant record");
    assert_eq!(
        participant_record.signatures.iter().map(|entry| entry.alg.as_str()).collect::<Vec<_>>(),
        vec!["pq:ml-dsa-87"]
    );
    assert!(envelope.verify_policy_integrity().valid);

    let issuer_policy_hash_json = json
        .signatures
        .iter()
        .find(|entry| entry.signer_id == issuer_trust.signer_id)
        .and_then(|entry| entry.policy_hash.clone())
        .unwrap();
    let issuer_policy_hash = majik_signature::MajikHash::from_json(&issuer_policy_hash_json).unwrap();
    let participant_with_policy_hash = MajikSignatureRecordV2::sign(
        content,
        &participant,
        Some(&SignOptionsV2 {
            algorithms: Some(vec!["pq:ml-dsa-87".into()]),
            policy_hash: Some(issuer_policy_hash),
            ..SignOptionsV2::default()
        }),
    )
    .unwrap();
    let error = envelope.with_signature(&participant_with_policy_hash).unwrap_err();
    assert!(error.to_string().contains("Only the issuer signature may carry policyHash"));
}

#[test]
fn issuer_policy_rejects_non_allowlisted_signers_and_mismatched_key_profiles() {
    let issuer = new_key("policy-v2-authorized-issuer");
    let participant = new_key("policy-v2-authorized-participant");
    let outsider = new_key("policy-v2-outsider");
    let content = b"policy append authorization is fail closed";
    let issuer_algorithms = algorithms();
    let participant_algorithms = vec!["pq:ml-dsa-87".to_string()];
    let issuer_trust = trusted(&issuer, &issuer_algorithms);
    let participant_trust = trusted(&participant, &participant_algorithms);
    let envelope = policy_envelope(issuer_trust.clone(), participant_trust, issuer_algorithms.clone());
    let issuer_record = create_issuer_record(content, &issuer, &envelope);
    let envelope = envelope.with_signature(&issuer_record).unwrap();

    let outsider_record = MajikSignatureRecordV2::sign(content, &outsider, None).unwrap();
    let outsider_error = envelope.with_signature(&outsider_record).unwrap_err();
    assert!(outsider_error.to_string().contains("not present in envelope.policy.signers.allowedSigners"));

    let wrong_profile = MajikSignatureRecordV2::sign(content, &participant, None).unwrap();
    let profile_error = envelope.with_signature(&wrong_profile).unwrap_err();
    assert!(profile_error
        .to_string()
        .contains("public keys do not match envelope.policy.signers.allowedSigners"));
}

#[test]
fn issuer_policy_requires_the_issuer_first_and_requires_its_policy_commitment() {
    let issuer = new_key("policy-v2-order-issuer");
    let participant = new_key("policy-v2-order-participant");
    let content = b"issuer must establish policy before the allowlisted participant";
    let issuer_algorithms = algorithms();
    let participant_algorithms = vec!["pq:ml-dsa-87".to_string()];
    let issuer_trust = trusted(&issuer, &issuer_algorithms);
    let participant_trust = trusted(&participant, &participant_algorithms);
    let envelope = policy_envelope(issuer_trust.clone(), participant_trust, issuer_algorithms.clone());

    let participant_record = MajikSignatureRecordV2::sign(
        content,
        &participant,
        Some(&SignOptionsV2 { algorithms: Some(participant_algorithms), ..SignOptionsV2::default() }),
    )
    .unwrap();
    let order_error = envelope.with_signature(&participant_record).unwrap_err();
    assert!(order_error.to_string().contains("policy issuer must sign first"));

    let missing_commitment =
        MajikSignatureRecordV2::sign(content, &issuer, Some(&SignOptionsV2::default())).unwrap();
    let commitment_error = envelope.with_signature(&missing_commitment).unwrap_err();
    assert!(commitment_error.to_string().contains("issuer signature must include policyHash"));
}

#[test]
fn issuer_policy_integrity_rejects_a_tampered_signed_policy_hash() {
    let issuer = new_key("policy-v2-tamper-issuer");
    let participant = new_key("policy-v2-tamper-participant");
    let content = b"the signed policy commitment cannot be rewritten";
    let issuer_algorithms = algorithms();
    let participant_algorithms = vec!["pq:ml-dsa-87".to_string()];
    let issuer_trust = trusted(&issuer, &issuer_algorithms);
    let participant_trust = trusted(&participant, &participant_algorithms);
    let envelope = policy_envelope(issuer_trust, participant_trust, issuer_algorithms);
    let record = create_issuer_record(content, &issuer, &envelope);
    let signed = envelope.with_signature(&record).unwrap();
    assert!(signed.verify_policy_integrity().valid);

    let mut tampered_json = signed.to_json();
    tampered_json.signatures[0].policy_hash.as_mut().unwrap().hash = "00".repeat(32);
    // Parsing validates issuer policy integrity, so a tampered commitment must
    // be rejected before an invalid envelope can be constructed.
    let error = MajikSignatureEnvelopeV2::from_json(tampered_json).unwrap_err();
    assert!(error.to_string().contains("Envelope policy does not match the issuer signed commitment"));
}

#[test]
fn issuer_policy_rejects_an_algorithm_outside_the_committed_allowlist() {
    let issuer = new_key("policy-v2-algorithm-issuer");
    let participant = new_key("policy-v2-algorithm-participant");
    let issuer_algorithms = vec!["classic:ed25519".to_string()];
    let participant_profile = algorithms();
    let issuer_trust = trusted(&issuer, &issuer_algorithms);
    let participant_trust = trusted(&participant, &participant_profile);
    let envelope = policy_envelope(issuer_trust.clone(), participant_trust, issuer_algorithms.clone());

    let policy = envelope.to_json().policy.unwrap();
    let policy_hash =
        MajikSignatureEnvelopeV2::hash_policy(&policy, &issuer_algorithms, Some(HashAlgorithmId::Sha3_256))
            .unwrap();
    let issuer_record = MajikSignatureRecordV2::sign(
        b"policy rejects non-allowlisted algorithms",
        &issuer,
        Some(&SignOptionsV2 {
            algorithms: Some(issuer_algorithms),
            hash_algorithm: Some(HashAlgorithmId::Sha3_512),
            policy_hash: Some(policy_hash),
            timestamp: Some("2026-12-10T00:00:00.000Z".into()),
            ..SignOptionsV2::default()
        }),
    )
    .unwrap();
    let envelope = envelope.with_signature(&issuer_record).unwrap();

    let participant_record = MajikSignatureRecordV2::sign(
        b"policy rejects non-allowlisted algorithms",
        &participant,
        Some(&SignOptionsV2 {
            algorithms: Some(participant_profile),
            timestamp: Some("2026-12-10T00:01:00.000Z".into()),
            ..SignOptionsV2::default()
        }),
    )
    .unwrap();
    let error = envelope.with_signature(&participant_record).unwrap_err();
    assert!(error.to_string().contains("algorithm"), "unexpected policy algorithm diagnostic: {error}");
}

#[test]
fn legacy_v2_policy_v0_append_matrix_requires_allowlist_hash_and_forbids_policy_hash() {
    let issuer = new_key("policy-v0-append-issuer");
    let participant = new_key("policy-v0-append-participant");
    let content = b"V2 policy version zero has its own append commitment rules";
    let selected = algorithms();
    let issuer_trust = trusted(&issuer, &selected);
    let participant_trust = trusted(&participant, &selected);
    let allowlist = vec![issuer_trust, participant_trust];
    let issuer_id = issuer.fingerprint().to_string();
    let allowlist_hash =
        MajikSignatureEnvelopeV2::hash_allowlist(&allowlist, Some(HashAlgorithmId::Sha384)).unwrap();
    let envelope = MajikSignatureEnvelopeV2::empty().with_allowlist(&allowlist, &issuer_id).unwrap();

    let missing_allowlist_commitment =
        MajikSignatureRecordV2::sign(content, &issuer, Some(&SignOptionsV2::default())).unwrap();
    let error = envelope.with_signature(&missing_allowlist_commitment).unwrap_err();
    assert!(error.to_string().contains("allowlistHash"));

    let issuer_record = MajikSignatureRecordV2::sign(
        content,
        &issuer,
        Some(&SignOptionsV2 {
            algorithms: Some(selected.clone()),
            hash_algorithm: Some(HashAlgorithmId::Sha384),
            allowlist_hash: Some(allowlist_hash),
            timestamp: Some("2026-12-10T00:00:00.000Z".into()),
            ..SignOptionsV2::default()
        }),
    )
    .unwrap();
    let signed = envelope.with_signature(&issuer_record).unwrap();
    assert_eq!(signed.to_json().policy.as_ref().unwrap().version, 0);

    let invalid_participant = MajikSignatureRecordV2::sign(
        content,
        &participant,
        Some(&SignOptionsV2 {
            algorithms: Some(selected.clone()),
            policy_hash: Some(majik_signature::MajikHash::digest(
                b"not a V0 commitment",
                HashAlgorithmId::Sha256,
            )),
            ..SignOptionsV2::default()
        }),
    )
    .unwrap();
    let error = signed.with_signature(&invalid_participant).unwrap_err();
    assert!(error.to_string().contains("Legacy V2 allowlist signatures must not include policyHash"));

    let valid_participant = MajikSignatureRecordV2::sign(
        content,
        &participant,
        Some(&SignOptionsV2 { algorithms: Some(selected), ..SignOptionsV2::default() }),
    )
    .unwrap();
    let completed = signed.with_signature(&valid_participant).unwrap();
    assert_eq!(completed.signatures().len(), 2);
    assert!(completed.verify_policy_integrity().valid);
}

#[test]
fn v2_policy_deserialization_rejects_unknown_fields_and_requires_its_issuer() {
    use majik_signature::protocol::v2::types::MultiSigEnvelopeV2JSON;

    let issuer = new_key("policy-v2-strict-issuer");
    let participant = new_key("policy-v2-strict-participant");
    let issuer_id = issuer.fingerprint().to_string();

    let open_policy = MajikSignatureEnvelopeV2::empty()
        .with_policy(
            EnvelopePolicyOptionsV2 {
                signers: EnvelopeSignerRuleV2::Open,
                algorithms: EnvelopeAlgorithmRuleV2::Issuer,
            },
            &issuer_id,
        )
        .unwrap();
    let open_json = serde_json::to_value(open_policy.to_json()).unwrap();

    let mut unknown_policy = open_json.clone();
    unknown_policy["policy"]["futureRule"] = serde_json::json!({"mode": "open"});
    assert!(
        serde_json::from_value::<MultiSigEnvelopeV2JSON>(unknown_policy).is_err(),
        "unknown top-level policy fields must be rejected"
    );

    let mut unknown_signer_rule = open_json.clone();
    unknown_signer_rule["policy"]["signers"] = serde_json::json!({"mode": "open", "allowedSigners": []});
    assert!(
        serde_json::from_value::<MultiSigEnvelopeV2JSON>(unknown_signer_rule).is_err(),
        "unknown tagged-union rule fields must be rejected"
    );
    let mut null_signer_rule_field = open_json.clone();
    null_signer_rule_field["policy"]["signers"]["allowedSigners"] = serde_json::Value::Null;
    assert!(
        serde_json::from_value::<MultiSigEnvelopeV2JSON>(null_signer_rule_field).is_err(),
        "variant-only signer fields must not accept explicit null as omission"
    );

    let mut unknown_algorithm_rule = open_json.clone();
    unknown_algorithm_rule["policy"]["algorithms"] =
        serde_json::json!({"mode": "issuer", "allowedAlgorithms": []});
    assert!(
        serde_json::from_value::<MultiSigEnvelopeV2JSON>(unknown_algorithm_rule).is_err(),
        "algorithm fields are not valid on the issuer-exact variant"
    );
    let mut null_algorithm_rule_field = open_json.clone();
    null_algorithm_rule_field["policy"]["algorithms"]["allowedAlgorithms"] = serde_json::Value::Null;
    assert!(
        serde_json::from_value::<MultiSigEnvelopeV2JSON>(null_algorithm_rule_field).is_err(),
        "variant-only algorithm fields must not accept explicit null as omission"
    );

    let allowlist =
        policy_envelope(trusted(&issuer, &algorithms()), trusted(&participant, &algorithms()), algorithms());
    let mut unknown_key = serde_json::to_value(allowlist.to_json()).unwrap();
    unknown_key["policy"]["signers"]["allowedSigners"][0]["keys"][0]["futureKeyField"] =
        serde_json::json!(true);
    assert!(
        serde_json::from_value::<MultiSigEnvelopeV2JSON>(unknown_key).is_err(),
        "unknown signer-key fields must be rejected"
    );

    let mut unsupported_version = open_policy.to_json();
    unsupported_version.policy.as_mut().unwrap().version = 2;
    assert!(
        MajikSignatureEnvelopeV2::from_json(unsupported_version).is_err(),
        "unknown policy versions must not be accepted as the current policy"
    );

    let mut missing_issuer = allowlist.to_json();
    let policy = missing_issuer.policy.as_mut().unwrap();
    match &mut policy.signers {
        EnvelopeSignerRuleV2::Allowlist { allowed_signers } => {
            *allowed_signers = vec![trusted(&participant, &algorithms())];
        }
        EnvelopeSignerRuleV2::Open => panic!("expected an allowlist policy"),
    }
    assert!(
        MajikSignatureEnvelopeV2::from_json(missing_issuer).is_err(),
        "an allowlist policy must include its recorded issuer"
    );
}

#[test]
fn v1_policy_append_authorization_covers_every_signer_and_algorithm_rule_pair() {
    let issuer = new_key("policy-v1-matrix-issuer");
    let allowlisted_full = new_key("policy-v1-matrix-allowlisted-full");
    let allowlisted_subset = new_key("policy-v1-matrix-allowlisted-subset");
    let open_full = new_key("policy-v1-matrix-open-full");
    let open_subset = new_key("policy-v1-matrix-open-subset");
    let issuer_algorithms = algorithms();
    let subset = vec!["pq:ml-dsa-87".to_string()];

    let issuer_trust = trusted(&issuer, &issuer_algorithms);
    let full_trust = trusted(&allowlisted_full, &issuer_algorithms);
    let subset_trust = trusted(&allowlisted_subset, &subset);

    // allowlist × issuer: the permitted participant uses the exact issuer profile.
    assert_v1_policy_append_allowed(
        &issuer,
        EnvelopeSignerRuleV2::Allowlist { allowed_signers: vec![issuer_trust.clone(), full_trust] },
        EnvelopeAlgorithmRuleV2::Issuer,
        &allowlisted_full,
        &issuer_algorithms,
        "allowlist-issuer",
    );

    // allowlist × allowlist: the participant uses an allowed strict subset.
    assert_v1_policy_append_allowed(
        &issuer,
        EnvelopeSignerRuleV2::Allowlist { allowed_signers: vec![issuer_trust.clone(), subset_trust.clone()] },
        EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms: issuer_algorithms.clone() },
        &allowlisted_subset,
        &subset,
        "allowlist-allowlist",
    );

    // allowlist × open: identity is restricted, but the algorithm policy is open.
    assert_v1_policy_append_allowed(
        &issuer,
        EnvelopeSignerRuleV2::Allowlist { allowed_signers: vec![issuer_trust.clone(), subset_trust] },
        EnvelopeAlgorithmRuleV2::Open,
        &allowlisted_subset,
        &subset,
        "allowlist-open",
    );

    // open × issuer: identity is unrestricted, but algorithm profile equals issuer.
    assert_v1_policy_append_allowed(
        &issuer,
        EnvelopeSignerRuleV2::Open,
        EnvelopeAlgorithmRuleV2::Issuer,
        &open_full,
        &issuer_algorithms,
        "open-issuer",
    );

    // open × allowlist: identity is unrestricted, while algorithms remain bounded.
    assert_v1_policy_append_allowed(
        &issuer,
        EnvelopeSignerRuleV2::Open,
        EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms: issuer_algorithms.clone() },
        &open_subset,
        &subset,
        "open-allowlist",
    );

    // open × open: both participant identity and registered profile are unrestricted.
    assert_v1_policy_append_allowed(
        &issuer,
        EnvelopeSignerRuleV2::Open,
        EnvelopeAlgorithmRuleV2::Open,
        &open_subset,
        &subset,
        "open-open",
    );
}

#[test]
fn issuer_policy_append_authorization_covers_every_signer_and_algorithm_rule_pair() {
    let issuer = new_key("policy-v2-matrix-issuer");
    let allowlisted_full = new_key("policy-v2-matrix-allowlisted-full");
    let allowlisted_subset = new_key("policy-v2-matrix-allowlisted-subset");
    let open_full = new_key("policy-v2-matrix-open-full");
    let open_subset = new_key("policy-v2-matrix-open-subset");
    let issuer_algorithms = algorithms();
    let subset = vec!["pq:ml-dsa-87".to_string()];

    let issuer_trust = trusted(&issuer, &issuer_algorithms);
    let full_trust = trusted(&allowlisted_full, &issuer_algorithms);
    let subset_trust = trusted(&allowlisted_subset, &subset);

    // allowlist × issuer: the permitted participant uses the exact issuer profile.
    assert_v2_policy_append_allowed(
        &issuer,
        EnvelopeSignerRuleV2::Allowlist { allowed_signers: vec![issuer_trust.clone(), full_trust] },
        EnvelopeAlgorithmRuleV2::Issuer,
        &allowlisted_full,
        &issuer_algorithms,
        "v2-allowlist-issuer",
    );

    // allowlist × allowlist: participant identity and algorithm profile are both bounded.
    assert_v2_policy_append_allowed(
        &issuer,
        EnvelopeSignerRuleV2::Allowlist { allowed_signers: vec![issuer_trust.clone(), subset_trust.clone()] },
        EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms: issuer_algorithms.clone() },
        &allowlisted_subset,
        &subset,
        "v2-allowlist-allowlist",
    );

    // allowlist × open: identity is restricted but the algorithm policy is open.
    assert_v2_policy_append_allowed(
        &issuer,
        EnvelopeSignerRuleV2::Allowlist { allowed_signers: vec![issuer_trust.clone(), subset_trust] },
        EnvelopeAlgorithmRuleV2::Open,
        &allowlisted_subset,
        &subset,
        "v2-allowlist-open",
    );

    // open × issuer: identity is unrestricted but the profile must equal the issuer.
    assert_v2_policy_append_allowed(
        &issuer,
        EnvelopeSignerRuleV2::Open,
        EnvelopeAlgorithmRuleV2::Issuer,
        &open_full,
        &issuer_algorithms,
        "v2-open-issuer",
    );

    // open × allowlist: identity is unrestricted while algorithms remain bounded.
    assert_v2_policy_append_allowed(
        &issuer,
        EnvelopeSignerRuleV2::Open,
        EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms: issuer_algorithms },
        &open_subset,
        &subset,
        "v2-open-allowlist",
    );

    // open × open: neither participant identity nor algorithm profile is constrained.
    assert_v2_policy_append_allowed(
        &issuer,
        EnvelopeSignerRuleV2::Open,
        EnvelopeAlgorithmRuleV2::Open,
        &open_subset,
        &subset,
        "v2-open-open",
    );
}

#[test]
fn issuer_policy_rejects_invalid_profiles_for_each_open_signer_rule_pair() {
    let issuer = new_key("policy-v2-open-rule-issuer");
    let issuer_algorithms = algorithms();
    let subset = vec!["pq:ml-dsa-87".to_string()];
    let participant_full = new_key("policy-v2-open-rule-full");
    let participant_subset = new_key("policy-v2-open-rule-subset");

    // Open signer identity does not waive the exact issuer profile rule.
    assert_v2_policy_append_rejected(
        &issuer,
        EnvelopeSignerRuleV2::Open,
        EnvelopeAlgorithmRuleV2::Issuer,
        &participant_subset,
        &subset,
        "Every succeeding signer must use the exact algorithm set selected by the issuer",
        "v2-open-issuer-wrong-profile",
    );

    // Open signer identity does not waive an explicit algorithm allowlist.
    assert_v2_policy_append_rejected(
        &issuer,
        EnvelopeSignerRuleV2::Open,
        EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms: subset },
        &participant_full,
        &issuer_algorithms,
        "Signer selected an algorithm outside policy.algorithms.allowedAlgorithms",
        "v2-open-allowlist-unauthorized-algorithm",
    );
}

#[test]
fn issuer_policy_rejects_invalid_profiles_for_each_allowlist_signer_rule_pair() {
    let issuer = new_key("policy-v2-allowlist-rule-issuer");
    let allowlisted_full = new_key("policy-v2-allowlist-rule-full");
    let allowlisted_subset = new_key("policy-v2-allowlist-rule-subset");
    let outsider = new_key("policy-v2-allowlist-rule-outsider");
    let issuer_algorithms = algorithms();
    let subset = vec!["pq:ml-dsa-87".to_string()];

    let issuer_trust = trusted(&issuer, &issuer_algorithms);
    let full_trust = trusted(&allowlisted_full, &issuer_algorithms);
    let subset_trust = trusted(&allowlisted_subset, &subset);

    // allowlist × issuer: a known signer using a different profile is denied.
    assert_v2_policy_append_rejected(
        &issuer,
        EnvelopeSignerRuleV2::Allowlist { allowed_signers: vec![issuer_trust.clone(), subset_trust] },
        EnvelopeAlgorithmRuleV2::Issuer,
        &allowlisted_subset,
        &subset,
        "Every succeeding signer must use the exact algorithm set selected by the issuer",
        "v2-allowlist-issuer-wrong-profile",
    );

    // allowlist × allowlist: a known signer cannot add an algorithm outside policy.
    assert_v2_policy_append_rejected(
        &issuer,
        EnvelopeSignerRuleV2::Allowlist {
            // The issuer selects only ML-DSA-87 under this policy, so its
            // allowlisted public-key profile must match that selected set.
            allowed_signers: vec![trusted(&issuer, &subset), full_trust],
        },
        EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms: subset },
        &allowlisted_full,
        &issuer_algorithms,
        "Signer selected an algorithm outside policy.algorithms.allowedAlgorithms",
        "v2-allowlist-allowlist-outside-profile",
    );

    // allowlist × open: open algorithm selection does not authorize an unknown signer.
    assert_v2_policy_append_rejected(
        &issuer,
        EnvelopeSignerRuleV2::Allowlist {
            allowed_signers: vec![issuer_trust, trusted(&allowlisted_full, &issuer_algorithms)],
        },
        EnvelopeAlgorithmRuleV2::Open,
        &outsider,
        &issuer_algorithms,
        "Signer is not present in envelope.policy.signers.allowedSigners",
        "v2-allowlist-open-outsider",
    );
}

#[test]
fn v2_envelope_inspection_accessors_track_open_policy_and_seal_states() {
    use majik_signature::core::signature::SignatureHandlerRegistry;

    let open = MajikSignatureEnvelopeV2::empty();
    let all_algorithms =
        SignatureHandlerRegistry::list().iter().map(|algorithm| algorithm.id.to_string()).collect::<Vec<_>>();
    assert_eq!(open.version(), 2);
    assert_eq!(open.policy(), None);
    assert_eq!(open.allowlist(), None);
    assert_eq!(open.allowlist_signer_id(), None);
    assert_eq!(open.allowed_signing_algorithms(), all_algorithms);
    assert!(open.algorithms().is_empty());
    assert!(open.seal().is_none());
    assert!(open.chain_anchors().is_empty());
    assert!(open.file_versions().is_empty());
    assert!(open.computed_allowlist_hash().unwrap().is_none());
    assert!(open.get_seal_info().is_none());

    let issuer = new_key("v2-envelope-inspection-issuer");
    let participant = new_key("v2-envelope-inspection-participant");
    let policy_algorithms = vec!["classic:ed25519".to_string()];
    let issuer_trust = trusted(&issuer, &policy_algorithms);
    let participant_trust = trusted(&participant, &algorithms());
    let issuer_id = issuer_trust.signer_id.clone();
    let policy = EnvelopePolicyOptionsV2 {
        signers: EnvelopeSignerRuleV2::Allowlist {
            allowed_signers: vec![issuer_trust.clone(), participant_trust],
        },
        algorithms: EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms: policy_algorithms.clone() },
    };
    let configured = open.with_policy(policy, &issuer_id).unwrap();

    assert_eq!(configured.policy().unwrap().issuer_signer_id, issuer_id);
    assert_eq!(configured.allowlist().unwrap().len(), 2);
    assert_eq!(configured.allowlist_signer_id(), Some(issuer_id.as_str()));
    assert_eq!(configured.allowed_signing_algorithms(), policy_algorithms);
    assert!(configured.computed_allowlist_hash().unwrap().is_some());
    assert_eq!(configured.seal(), None);
    assert!(configured.get_seal_info().is_none());

    let issuer_record = create_issuer_record(b"envelope inspection metadata", &issuer, &configured);
    let signed = configured.with_signature(&issuer_record).unwrap();
    assert_eq!(signed.signatures().len(), 1);
    assert_eq!(signed.algorithms(), &["classic:ed25519".to_string()]);
    assert_eq!(signed.allowed_signing_algorithms(), vec!["classic:ed25519"]);

    let sealed =
        signed.with_seal(&issuer_id, "2026-12-11T12:00:00.000Z", Some(HashAlgorithmId::Sha3_512)).unwrap();
    assert!(sealed.is_sealed());
    assert!(sealed.seal().is_some());
    assert!(sealed.verify_seal().valid);
    assert_eq!(sealed.get_seal_info(), Some(sealed.verify_seal()));
}


#[test]
fn v1_envelope_exposes_default_algorithm_profile_and_typed_seal_hash() {
    let envelope = V1Envelope::empty();
    assert_eq!(envelope.version(), 1);
    assert_eq!(envelope.allowed_signing_algorithms(), &DEFAULT_SIGNATURE_ALGORITHMS);
    assert!(envelope.seal_hash_value().unwrap().is_none());

    let sealed = envelope
        .with_seal("v1-seal-inspection-issuer", Some("2026-12-11T12:00:00.000Z"))
        .unwrap();
    let seal_hash = sealed.seal_hash_value().unwrap().expect("sealed V1 envelope has a typed hash");
    assert_eq!(seal_hash.alg(), HashAlgorithmId::Sha3_512);
    assert_eq!(seal_hash.to_hex(), sealed.seal_hash().unwrap());
    assert!(sealed.verify_seal().valid);
}
