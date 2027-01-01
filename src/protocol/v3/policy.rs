//! Canonical V3 envelope policy validation, commitments, and requirement evaluation.
//!
//! The policy payload is shared with TypeScript and uses the domain
//! `majik-envelope-policy-v3:` followed by deterministic CBOR for
//! `{ v: 3, policy }`. This module contains no signer-trust lookup; verified
//! and caller-trusted identity sets are supplied independently by the caller.

use std::collections::BTreeSet;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use crate::core::cbor::deterministic::{encode_deterministic_cbor, DeterministicCborValue as CborValue};
use crate::core::constants::{
    MAX_ALGORITHM_ID_CHARS, MAX_ALLOWLIST_ENTRIES, MAX_SIGNATURE_ALGORITHMS_PER_RECORD,
};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{HashAlgorithmId, MajikHash};
use crate::core::signature::{SignatureHandlerRegistry, SignatureValidator};
use crate::protocol::v3::types::{
    EnvelopeAlgorithmRuleV3, EnvelopePolicyV3, EnvelopeQuorumV3, EnvelopeSignerRuleV3, ExpectedSignerV3,
    PolicyEvaluationV3, SignerKeyEntryV3,
};

type R<T> = MajikSignatureResult<T>;

/// Domain separator for canonical V3 envelope-policy commitments.
pub const MAJIK_ENVELOPE_POLICY_V3_DOMAIN: &str = "majik-envelope-policy-v3:";

/// Caller-supplied additions to a V3 policy's required-signer and quorum checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyEvaluationOptionsV3 {
    /// Additional signer fingerprints required by this verification operation.
    pub required_signers: Vec<String>,
    /// Optional caller-supplied quorum; the greater of this and the policy quorum applies.
    pub quorum: Option<EnvelopeQuorumV3>,
}

fn canonical_fingerprint(value: &str, field: &str) -> R<Vec<u8>> {
    if value.len() != 44 {
        return Err(MajikSignatureError::validation(
            format!("{field} must be canonical Base64 encoding of exactly 32 bytes"),
            Some(field),
        ));
    }
    let bytes = B64.decode(value).map_err(|error| {
        MajikSignatureError::validation_with_cause(
            format!("{field} must be canonical Base64 encoding of exactly 32 bytes"),
            Some(field),
            MajikSignatureError::with_cause("Base64 decoding failed", error),
        )
    })?;
    if bytes.len() != 32 || B64.encode(&bytes) != value {
        return Err(MajikSignatureError::validation(
            format!("{field} must be canonical Base64 encoding of exactly 32 bytes"),
            Some(field),
        ));
    }
    Ok(bytes)
}

fn canonical_key_entry(input: &SignerKeyEntryV3, field: &str) -> R<SignerKeyEntryV3> {
    if input.id.is_empty() || input.id.len() > MAX_ALGORITHM_ID_CHARS {
        return Err(MajikSignatureError::validation(
            format!("{field}.id must be a non-empty bounded KeyId"),
            Some(field),
        ));
    }
    SignatureValidator::validate_public_key(&input.id, &input.public_key, &format!("{field}.publicKey"))?;
    Ok(input.clone())
}

fn canonical_signer(input: &ExpectedSignerV3, index: usize) -> R<ExpectedSignerV3> {
    let signer_field = format!("allowedSigners[{index}]");
    canonical_fingerprint(&input.signer_id, &format!("{signer_field}.signerId"))?;
    if input.keys.is_empty() || input.keys.len() > MAX_SIGNATURE_ALGORITHMS_PER_RECORD {
        return Err(MajikSignatureError::validation(
            format!(
                "{signer_field}.keys must contain between 1 and {MAX_SIGNATURE_ALGORITHMS_PER_RECORD} keys"
            ),
            Some("signers"),
        ));
    }

    let mut keys = input
        .keys
        .iter()
        .enumerate()
        .map(|(key_index, entry)| canonical_key_entry(entry, &format!("{signer_field}.keys[{key_index}]")))
        .collect::<R<Vec<_>>>()?;
    keys.sort_by(|left, right| left.id.cmp(&right.id));
    if keys.windows(2).any(|pair| pair[0].id == pair[1].id) {
        return Err(MajikSignatureError::validation(
            format!("{signer_field} contains duplicate KeyIds"),
            Some("signers"),
        ));
    }

    Ok(ExpectedSignerV3 { signer_id: input.signer_id.clone(), keys })
}

/// Validate and canonicalize a V3 issuer policy.
///
/// All arrays that participate in a policy commitment are sorted by their
/// canonical text identifier. Duplicate signer identities, KeyIds, required
/// signers, or algorithm IDs are rejected.
pub fn canonicalize_envelope_policy_v3(input: &EnvelopePolicyV3) -> R<EnvelopePolicyV3> {
    if input.version != 3 {
        return Err(MajikSignatureError::validation("V3 envelope policy version must be 3", Some("version")));
    }
    canonical_fingerprint(&input.issuer_signer_id, "policy.issuerSignerId")?;

    let issuer_algorithms = SignatureHandlerRegistry::resolve(&input.issuer_algorithms)?;
    if issuer_algorithms.len() != input.issuer_algorithms.len() {
        return Err(MajikSignatureError::validation(
            "policy.issuerAlgorithms must contain unique algorithm IDs",
            Some("issuerAlgorithms"),
        ));
    }

    let signers = match &input.signers {
        EnvelopeSignerRuleV3::Open => EnvelopeSignerRuleV3::Open,
        EnvelopeSignerRuleV3::Allowlist { allowed_signers } => {
            if allowed_signers.is_empty() || allowed_signers.len() > MAX_ALLOWLIST_ENTRIES {
                return Err(MajikSignatureError::validation(
                    format!("policy.signers.allowedSigners must contain between 1 and {MAX_ALLOWLIST_ENTRIES} signers"),
                    Some("signers"),
                ));
            }
            let mut normalized = allowed_signers
                .iter()
                .enumerate()
                .map(|(index, signer)| canonical_signer(signer, index))
                .collect::<R<Vec<_>>>()?;
            normalized.sort_by(|left, right| left.signer_id.cmp(&right.signer_id));
            if normalized.windows(2).any(|pair| pair[0].signer_id == pair[1].signer_id) {
                return Err(MajikSignatureError::validation(
                    "policy.signers.allowedSigners must not contain duplicate signer IDs",
                    Some("signers"),
                ));
            }
            if !normalized.iter().any(|signer| signer.signer_id == input.issuer_signer_id) {
                return Err(MajikSignatureError::validation(
                    "The policy issuer must be present in the signer allowlist",
                    Some("signers"),
                ));
            }
            EnvelopeSignerRuleV3::Allowlist { allowed_signers: normalized }
        }
    };

    let algorithms = match &input.algorithms {
        EnvelopeAlgorithmRuleV3::Issuer => EnvelopeAlgorithmRuleV3::Issuer,
        EnvelopeAlgorithmRuleV3::Open => EnvelopeAlgorithmRuleV3::Open,
        EnvelopeAlgorithmRuleV3::Allowlist { allowed_algorithms } => {
            let normalized = SignatureHandlerRegistry::resolve(allowed_algorithms)?;
            if issuer_algorithms.iter().any(|id| !normalized.contains(id)) {
                return Err(MajikSignatureError::validation(
                    "The issuer algorithm set must be included in the committed algorithm allowlist",
                    Some("algorithms"),
                ));
            }
            EnvelopeAlgorithmRuleV3::Allowlist { allowed_algorithms: normalized }
        }
    };

    let required_signers = if let Some(required) = &input.required_signers {
        if required.len() > MAX_ALLOWLIST_ENTRIES {
            return Err(MajikSignatureError::validation(
                format!("policy.requiredSigners cannot exceed {MAX_ALLOWLIST_ENTRIES} identities"),
                Some("requiredSigners"),
            ));
        }
        let mut normalized = required
            .iter()
            .enumerate()
            .map(|(index, value)| {
                canonical_fingerprint(value, &format!("policy.requiredSigners[{index}]"))?;
                Ok(value.clone())
            })
            .collect::<R<Vec<_>>>()?;
        normalized.sort();
        if normalized.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(MajikSignatureError::validation(
                "policy.requiredSigners must be unique",
                Some("requiredSigners"),
            ));
        }
        if let EnvelopeSignerRuleV3::Allowlist { allowed_signers } = &signers {
            if normalized
                .iter()
                .any(|required_id| !allowed_signers.iter().any(|signer| signer.signer_id == *required_id))
            {
                return Err(MajikSignatureError::validation(
                    "Every required signer must exist in the committed signer allowlist",
                    Some("requiredSigners"),
                ));
            }
        }
        Some(normalized)
    } else {
        None
    };

    let quorum = if let Some(quorum) = input.quorum {
        if quorum.minimum_signers == 0 || quorum.minimum_signers > MAX_ALLOWLIST_ENTRIES {
            return Err(MajikSignatureError::validation(
                format!("policy.quorum.minimumSigners must be between 1 and {MAX_ALLOWLIST_ENTRIES}"),
                Some("quorum"),
            ));
        }
        if let EnvelopeSignerRuleV3::Allowlist { allowed_signers } = &signers {
            if quorum.minimum_signers > allowed_signers.len() {
                return Err(MajikSignatureError::validation(
                    "policy quorum cannot exceed the committed signer allowlist size",
                    Some("quorum"),
                ));
            }
        }
        Some(quorum)
    } else {
        None
    };

    Ok(EnvelopePolicyV3 {
        version: 3,
        issuer_signer_id: input.issuer_signer_id.clone(),
        issuer_algorithms,
        signers,
        algorithms,
        required_signers,
        quorum,
    })
}

fn signer_to_cbor(signer: &ExpectedSignerV3) -> R<CborValue> {
    canonical_fingerprint(&signer.signer_id, "signer.signerId")?;
    let keys = signer
        .keys
        .iter()
        .map(|entry| {
            SignatureValidator::validate_public_key(&entry.id, &entry.public_key, "signer.keys.publicKey")?;
            Ok(CborValue::Map(vec![
                ("id".to_string(), CborValue::Text(entry.id.clone())),
                ("publicKey".to_string(), CborValue::Text(entry.public_key.clone())),
            ]))
        })
        .collect::<R<Vec<_>>>()?;
    Ok(CborValue::Map(vec![
        ("signerId".to_string(), CborValue::Text(signer.signer_id.clone())),
        ("keys".to_string(), CborValue::Array(keys)),
    ]))
}

fn policy_to_cbor(policy: &EnvelopePolicyV3) -> R<CborValue> {
    canonical_fingerprint(&policy.issuer_signer_id, "policy.issuerSignerId")?;
    let mut fields = vec![
        ("version".to_string(), CborValue::Integer(3)),
        ("issuerSignerId".to_string(), CborValue::Text(policy.issuer_signer_id.clone())),
        (
            "issuerAlgorithms".to_string(),
            CborValue::Array(policy.issuer_algorithms.iter().cloned().map(CborValue::Text).collect()),
        ),
    ];

    let signer_rule = match &policy.signers {
        EnvelopeSignerRuleV3::Open => {
            CborValue::Map(vec![("mode".to_string(), CborValue::Text("open".to_string()))])
        }
        EnvelopeSignerRuleV3::Allowlist { allowed_signers } => {
            let values = allowed_signers.iter().map(signer_to_cbor).collect::<R<Vec<_>>>()?;
            CborValue::Map(vec![
                ("mode".to_string(), CborValue::Text("allowlist".to_string())),
                ("allowedSigners".to_string(), CborValue::Array(values)),
            ])
        }
    };
    fields.push(("signers".to_string(), signer_rule));

    let algorithm_rule = match &policy.algorithms {
        EnvelopeAlgorithmRuleV3::Issuer => {
            CborValue::Map(vec![("mode".to_string(), CborValue::Text("issuer".to_string()))])
        }
        EnvelopeAlgorithmRuleV3::Open => {
            CborValue::Map(vec![("mode".to_string(), CborValue::Text("open".to_string()))])
        }
        EnvelopeAlgorithmRuleV3::Allowlist { allowed_algorithms } => CborValue::Map(vec![
            ("mode".to_string(), CborValue::Text("allowlist".to_string())),
            (
                "allowedAlgorithms".to_string(),
                CborValue::Array(allowed_algorithms.iter().cloned().map(CborValue::Text).collect()),
            ),
        ]),
    };
    fields.push(("algorithms".to_string(), algorithm_rule));

    if let Some(required) = &policy.required_signers {
        let values = required
            .iter()
            .enumerate()
            .map(|(index, signer)| {
                canonical_fingerprint(signer, &format!("requiredSigners[{index}]")).map(CborValue::Bytes)
            })
            .collect::<R<Vec<_>>>()?;
        fields.push(("requiredSigners".to_string(), CborValue::Array(values)));
    }
    if let Some(quorum) = policy.quorum {
        fields.push((
            "quorum".to_string(),
            CborValue::Map(vec![(
                "minimumSigners".to_string(),
                CborValue::Integer(quorum.minimum_signers as i64),
            )]),
        ));
    }

    Ok(CborValue::Map(fields))
}

/// Build the exact domain-separated deterministic-CBOR bytes committed by a V3 issuer policy.
pub fn build_envelope_policy_payload_v3(input: &EnvelopePolicyV3) -> R<Vec<u8>> {
    let policy = canonicalize_envelope_policy_v3(input)?;
    let body = encode_deterministic_cbor(&CborValue::Map(vec![
        ("v".to_string(), CborValue::Integer(3)),
        ("policy".to_string(), policy_to_cbor(&policy)?),
    ]))
    .map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to encode V3 envelope policy", error)
    })?;
    let mut output = Vec::with_capacity(MAJIK_ENVELOPE_POLICY_V3_DOMAIN.len().saturating_add(body.len()));
    output.extend_from_slice(MAJIK_ENVELOPE_POLICY_V3_DOMAIN.as_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

/// Hash a canonical V3 envelope policy with the requested registered digest algorithm.
pub fn hash_envelope_policy_v3(input: &EnvelopePolicyV3, algorithm: HashAlgorithmId) -> R<MajikHash> {
    let payload = build_envelope_policy_payload_v3(input)?;
    Ok(MajikHash::digest(&payload, algorithm))
}

/// Ensure a signer and selected algorithms are authorized by a canonical V3 envelope policy.
pub fn assert_signer_authorized_v3(
    input: &EnvelopePolicyV3,
    signer: &ExpectedSignerV3,
    algorithms: &[String],
) -> R<()> {
    let policy = canonicalize_envelope_policy_v3(input)?;
    let normalized_signer = canonical_signer(signer, 0)?;

    if let EnvelopeSignerRuleV3::Allowlist { allowed_signers } = &policy.signers {
        let authorized = allowed_signers.iter().any(|candidate| {
            candidate.signer_id == normalized_signer.signer_id && candidate.keys == normalized_signer.keys
        });
        if !authorized {
            return Err(MajikSignatureError::allowlist(
                "Signer public keys are not authorized by the V3 envelope policy",
                normalized_signer.signer_id,
            ));
        }
    }

    let selected = SignatureHandlerRegistry::resolve(algorithms)?;
    match &policy.algorithms {
        EnvelopeAlgorithmRuleV3::Issuer if selected != policy.issuer_algorithms => {
            return Err(MajikSignatureError::validation(
                "Signer must use the exact algorithm set committed by the V3 policy issuer",
                Some("algorithms"),
            ));
        }
        EnvelopeAlgorithmRuleV3::Allowlist { allowed_algorithms }
            if selected.iter().any(|id| !allowed_algorithms.contains(id)) =>
        {
            return Err(MajikSignatureError::validation(
                "Signer selected an algorithm outside the V3 policy allowlist",
                Some("algorithms"),
            ));
        }
        _ => {}
    }

    if selected.iter().any(|id| !normalized_signer.keys.iter().any(|key| key.id == *id)) {
        return Err(MajikSignatureError::validation(
            "Signer does not provide a public key for every selected algorithm",
            Some("keys"),
        ));
    }
    Ok(())
}

/// Evaluate required signer and quorum rules against separate verified and caller-trusted identities.
pub fn evaluate_policy_requirements_v3(
    input: &EnvelopePolicyV3,
    verified_signer_ids: &[String],
    trusted_signer_ids: &[String],
    options: &PolicyEvaluationOptionsV3,
) -> R<PolicyEvaluationV3> {
    let policy = canonicalize_envelope_policy_v3(input)?;
    let verified = verified_signer_ids
        .iter()
        .enumerate()
        .map(|(index, id)| {
            canonical_fingerprint(id, &format!("verifiedSignerIds[{index}]"))?;
            Ok(id.clone())
        })
        .collect::<R<BTreeSet<_>>>()?;
    let trusted = trusted_signer_ids
        .iter()
        .enumerate()
        .map(|(index, id)| {
            canonical_fingerprint(id, &format!("trustedSignerIds[{index}]"))?;
            Ok(id.clone())
        })
        .collect::<R<BTreeSet<_>>>()?;

    if !trusted.is_subset(&verified) {
        return Err(MajikSignatureError::validation(
            "trustedSignerIds must be a subset of verifiedSignerIds",
            Some("trustedSignerIds"),
        ));
    }

    if options.required_signers.len() > MAX_ALLOWLIST_ENTRIES {
        return Err(MajikSignatureError::validation(
            format!("requiredSigners cannot exceed {MAX_ALLOWLIST_ENTRIES} identities"),
            Some("requiredSigners"),
        ));
    }
    let additional_required = options
        .required_signers
        .iter()
        .enumerate()
        .map(|(index, id)| {
            canonical_fingerprint(id, &format!("requiredSigners[{index}]"))?;
            Ok(id.clone())
        })
        .collect::<R<BTreeSet<_>>>()?;
    let mut required =
        policy.required_signers.clone().unwrap_or_default().into_iter().collect::<BTreeSet<_>>();
    required.extend(additional_required);

    if let Some(quorum) = options.quorum {
        if quorum.minimum_signers == 0 || quorum.minimum_signers > MAX_ALLOWLIST_ENTRIES {
            return Err(MajikSignatureError::validation(
                format!("quorum.minimumSigners must be between 1 and {MAX_ALLOWLIST_ENTRIES}"),
                Some("quorum"),
            ));
        }
    }
    let minimum_signers = policy
        .quorum
        .map(|value| value.minimum_signers)
        .into_iter()
        .chain(options.quorum.map(|value| value.minimum_signers))
        .max();

    let required_signers = required.iter().cloned().collect::<Vec<_>>();
    let missing_required_signers = required.difference(&verified).cloned().collect::<Vec<_>>();
    let missing_trusted_required_signers = required.difference(&trusted).cloned().collect::<Vec<_>>();
    let quorum_satisfied = minimum_signers.is_none_or(|minimum| verified.len() >= minimum);
    let trusted_quorum_satisfied = minimum_signers.is_none_or(|minimum| trusted.len() >= minimum);
    let satisfied = missing_required_signers.is_empty() && quorum_satisfied;
    let trusted_satisfied = missing_trusted_required_signers.is_empty() && trusted_quorum_satisfied;

    let reason_parts = [
        (!missing_required_signers.is_empty()).then_some("One or more required V3 signers are missing"),
        (!quorum_satisfied).then_some("The V3 signer quorum is not met"),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    let trusted_reason_parts = [
        (!missing_trusted_required_signers.is_empty())
            .then_some("One or more required V3 signers are not trusted"),
        (!trusted_quorum_satisfied).then_some("The trusted V3 signer quorum is not met"),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();

    Ok(PolicyEvaluationV3 {
        satisfied,
        trusted_satisfied,
        required_signers,
        missing_required_signers,
        missing_trusted_required_signers,
        minimum_signers,
        verified_signer_count: verified.len(),
        trusted_signer_count: trusted.len(),
        quorum_satisfied,
        trusted_quorum_satisfied,
        reason: (!reason_parts.is_empty()).then(|| reason_parts.join("; ")),
        trusted_reason: (!trusted_reason_parts.is_empty()).then(|| trusted_reason_parts.join("; ")),
    })
}
