//! Algorithm-agile V2 chronological signing-order verification.
//!
//! Historical signatures in a revision-aware envelope are checked against their
//! signed commitments. Only the latest revision is verified against the supplied
//! bytes. Trusted TSA keys are explicit inputs; an embedded TSA token alone is
//! never treated as an independently trusted clock.

use std::collections::{HashMap, HashSet};

use jiff::Timestamp;

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{HashAlgorithmId, MajikHash};
use crate::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use crate::protocol::v2::signature::MajikSignatureRecordV2;
use crate::protocol::v2::types::{
    ExpectedSignerV2, OrderViolationV2, SignatureOrderResultV2, SignerOrderStatusV2, SoftTieWarningV2,
    TimestampSourceV2, VerificationResultV2,
};

type R<T> = MajikSignatureResult<T>;

/// Options for V2 signing-order verification.
#[derive(Debug, Clone, Default)]
pub struct VerifySignatureOrderV2Options {
    /// Require every envelope signer to appear in the supplied expected order.
    pub strict: bool,
    /// Additional independently trusted signer keys for envelope records outside expectedOrder.
    pub expected_signers: Option<Vec<ExpectedSignerV2>>,
    /// Permit embedded signer public keys when no caller-supplied key is available.
    pub allow_embedded_signers: bool,
    /// TSA signer keys independently trusted by the caller.
    pub trusted_tsa_signers: Option<Vec<ExpectedSignerV2>>,
    /// Optional deterministic verification-time override.
    pub now: Option<Timestamp>,
}

fn embedded_signer(record: &MajikSignatureRecordV2) -> ExpectedSignerV2 {
    ExpectedSignerV2 { signer_id: record.signer_id().to_string(), keys: record.keys().to_vec() }
}

fn validate_signer_list(signers: &[ExpectedSignerV2], field: &str, allow_empty: bool) -> R<()> {
    if (!allow_empty && signers.is_empty()) || signers.len() > 10_000 {
        return Err(MajikSignatureError::validation(
            format!("{field} must contain {} to 10000 signer(s)", if allow_empty { 0 } else { 1 }),
            Some(field),
        ));
    }
    let mut ids = HashSet::with_capacity(signers.len());
    for (index, signer) in signers.iter().enumerate() {
        if signer.signer_id.is_empty()
            || signer.signer_id.len() > 256
            || signer.keys.is_empty()
            || signer.keys.len() > 32
        {
            return Err(MajikSignatureError::validation(
                format!("{field}[{index}] is not a valid expected-signer descriptor"),
                Some(field),
            ));
        }
        if !ids.insert(signer.signer_id.as_str()) {
            return Err(MajikSignatureError::validation(
                format!("Duplicate signerId in {field}: {}", signer.signer_id),
                Some(field),
            ));
        }
        let mut algorithms = HashSet::with_capacity(signer.keys.len());
        for key in &signer.keys {
            if key.id.is_empty()
                || key.id.len() > 128
                || key.public_key.is_empty()
                || key.public_key.len() > 32_768
                || !algorithms.insert(key.id.as_str())
            {
                return Err(MajikSignatureError::validation(
                    format!("{field}[{index}] contains an invalid or duplicate algorithm key"),
                    Some(field),
                ));
            }
        }
    }
    Ok(())
}

/// Find the revision-chain entry committed to by a signer record.
pub fn find_signature_revision_index(
    record: &MajikSignatureRecordV2,
    envelope: &MajikSignatureEnvelopeV2,
) -> R<Option<usize>> {
    let versions = envelope.file_versions();
    if versions.is_empty() {
        return Ok(None);
    }

    let signature = record.to_json();
    let digest = record.content_hash()?;
    let chain_hash = signature.version_chain_hash.as_ref();

    for (index, version) in versions.iter().enumerate() {
        let version_digest = MajikHash::from_json(&version.content_hash)?;
        if !digest.equals(&version_digest) {
            continue;
        }
        if version.created_by.as_deref().is_some_and(|creator| creator != record.signer_id()) {
            continue;
        }

        if let Some(chain_hash_json) = chain_hash {
            let algorithm = HashAlgorithmId::parse(&chain_hash_json.alg)?;
            let expected =
                MajikSignatureEnvelopeV2::hash_file_version_chain(&versions[..=index], Some(algorithm))?;
            if expected.equals(&MajikHash::from_json(chain_hash_json)?) {
                return Ok(Some(index));
            }
        } else if record.payload_version() == 1 && version.timestamp == record.timestamp() {
            return Ok(Some(index));
        }
    }

    Ok(None)
}

fn trusted_signer<'a>(
    id: &str,
    expected_order: &'a HashMap<&str, &'a ExpectedSignerV2>,
    additional: &'a [ExpectedSignerV2],
) -> Option<&'a ExpectedSignerV2> {
    expected_order.get(id).copied().or_else(|| additional.iter().find(|entry| entry.signer_id == id))
}

fn invalid_verification(record: &MajikSignatureRecordV2, reason: String) -> VerificationResultV2 {
    VerificationResultV2 {
        valid: false,
        signer_id: Some(record.signer_id().to_string()),
        content_hash: Some(record.to_json().content_hash),
        algorithms: Some(record.algorithms()),
        timestamp: record.timestamp().to_string(),
        content_type: record.content_type().map(str::to_string),
        expired: None,
        reason: Some(reason),
    }
}

/// Verify signer identities, revision-aware signature commitments, chronological
/// order, envelope integrity, and the latest supplied file bytes.
pub fn verify_signature_order_v2(
    envelope: &MajikSignatureEnvelopeV2,
    original_bytes: &[u8],
    expected_order: &[ExpectedSignerV2],
    options: Option<&VerifySignatureOrderV2Options>,
) -> R<SignatureOrderResultV2> {
    let defaults = VerifySignatureOrderV2Options::default();
    let options = options.unwrap_or(&defaults);
    validate_signer_list(expected_order, "expectedOrder", false)?;
    if let Some(signers) = options.expected_signers.as_deref() {
        validate_signer_list(signers, "expectedSigners", true)?;
    }
    if let Some(signers) = options.trusted_tsa_signers.as_deref() {
        validate_signer_list(signers, "trustedTsaSigners", true)?;
    }

    let versions = envelope.file_versions();
    let latest_version = versions.last();
    let additional = options.expected_signers.as_deref().unwrap_or_default();
    let expected_by_id: HashMap<&str, &ExpectedSignerV2> =
        expected_order.iter().map(|signer| (signer.signer_id.as_str(), signer)).collect();
    let signatures_by_id: HashMap<&str, &MajikSignatureRecordV2> =
        envelope.signatures().iter().map(|record| (record.signer_id(), record)).collect();

    let policy_integrity = envelope.verify_policy_integrity();
    let base_chain_integrity = envelope.verify_version_chain_integrity();
    let signature_chain_integrity = envelope.verify_signature_revision_integrity();
    let version_chain_integrity =
        if !base_chain_integrity.valid { base_chain_integrity } else { signature_chain_integrity };
    let seal_integrity = if envelope.is_sealed() {
        envelope.verify_seal()
    } else {
        crate::protocol::v2::types::IntegrityResultV2 { valid: true, reason: None }
    };
    let integrity_valid = policy_integrity.valid && version_chain_integrity.valid && seal_integrity.valid;

    // Every envelope signature must at least have a valid signed commitment. For
    // revision-aware files, historic signatures are not re-verified against the
    // current revision's bytes.
    let mut invalid_envelope_signers = Vec::new();
    for record in envelope.signatures() {
        let supplied = trusted_signer(record.signer_id(), &expected_by_id, additional);
        if supplied.is_none() && options.expected_signers.is_some() && !options.allow_embedded_signers {
            invalid_envelope_signers.push(record.signer_id().to_string());
            continue;
        }
        let embedded;
        let signer = if let Some(signer) = supplied {
            signer
        } else {
            embedded = embedded_signer(record);
            &embedded
        };
        let verification = if versions.is_empty() {
            record.verify(original_bytes, signer, options.now)?
        } else {
            record.verify_commitment(signer, options.now)?
        };
        if !verification.valid {
            invalid_envelope_signers.push(record.signer_id().to_string());
        }
    }
    let envelope_signatures_valid = invalid_envelope_signers.is_empty();

    let mut file_content_valid = !envelope.signatures().is_empty();
    let mut latest_key_source = "embedded".to_string();
    let mut file_content_reason = None;
    if let Some(latest) = latest_version {
        let expected_digest = MajikHash::from_json(&latest.content_hash)?;
        let actual_digest = MajikHash::digest(original_bytes, expected_digest.alg());
        if !expected_digest.equals(&actual_digest) {
            file_content_valid = false;
            file_content_reason =
                Some("Latest file bytes do not match the final fileVersions content hash".to_string());
        }

        let latest_record = envelope
            .signatures()
            .iter()
            .rev()
            .find_map(|record| match find_signature_revision_index(record, envelope) {
                Ok(Some(index)) if index + 1 == versions.len() => Some(Ok(record)),
                Ok(_) => None,
                Err(error) => Some(Err(error)),
            })
            .transpose()?;

        match latest_record {
            None => {
                file_content_valid = false;
                file_content_reason
                    .get_or_insert_with(|| "No signature matches the latest file revision".into());
            }
            Some(record) => {
                let supplied = trusted_signer(record.signer_id(), &expected_by_id, additional);
                if let Some(_) = supplied {
                    latest_key_source = "caller".into();
                }
                if supplied.is_none() && options.expected_signers.is_some() && !options.allow_embedded_signers
                {
                    file_content_valid = false;
                    file_content_reason.get_or_insert_with(|| {
                        format!(
                            "No trusted public-key set was supplied for latest signer {}",
                            record.signer_id()
                        )
                    });
                } else {
                    let embedded;
                    let signer = if let Some(signer) = supplied {
                        signer
                    } else {
                        embedded = embedded_signer(record);
                        &embedded
                    };
                    let verification = record.verify(original_bytes, signer, options.now)?;
                    if !verification.valid {
                        file_content_valid = false;
                        file_content_reason.get_or_insert_with(|| {
                            verification
                                .reason
                                .unwrap_or_else(|| "Latest file signature verification failed".into())
                        });
                    }
                }
            }
        }
    }

    let mut signers = Vec::with_capacity(expected_order.len());
    let mut pending_signers = Vec::new();
    let mut invalid_signers = Vec::new();
    let mut considered = Vec::<(String, String, Timestamp)>::new();
    let mut untrusted_tsa_signers = Vec::new();
    let mut uses_unattested_timestamp = false;

    for (position, expected) in expected_order.iter().enumerate() {
        let Some(record) = signatures_by_id.get(expected.signer_id.as_str()).copied() else {
            pending_signers.push(expected.signer_id.clone());
            signers.push(SignerOrderStatusV2 {
                signer_id: expected.signer_id.clone(),
                expected_position: position,
                has_signed: false,
                valid: None,
                reason: None,
                effective_timestamp: None,
                timestamp_source: None,
            });
            continue;
        };

        let verification = if versions.is_empty() {
            record.verify(original_bytes, expected, options.now)?
        } else {
            match find_signature_revision_index(record, envelope)? {
                None => invalid_verification(
                    record,
                    "No fileVersions entry matches this signer's signed revision".into(),
                ),
                Some(_index) if record.payload_version() == 2 && record.version_chain_hash()?.is_none() => {
                    invalid_verification(
                        record,
                        "V2 file signature is missing its revision-chain commitment".into(),
                    )
                }
                Some(index) if index + 1 == versions.len() => {
                    record.verify(original_bytes, expected, options.now)?
                }
                Some(_) => record.verify_commitment(expected, options.now)?,
            }
        };

        if !verification.valid {
            invalid_signers.push(expected.signer_id.clone());
            signers.push(SignerOrderStatusV2 {
                signer_id: expected.signer_id.clone(),
                expected_position: position,
                has_signed: true,
                valid: Some(false),
                reason: verification.reason,
                effective_timestamp: Some(record.timestamp().to_string()),
                timestamp_source: Some(TimestampSourceV2::SelfReported),
            });
            continue;
        }

        let (effective_timestamp, source) = if let Some(token) = record.tsa() {
            let trusted_tsa = options
                .trusted_tsa_signers
                .as_deref()
                .unwrap_or_default()
                .iter()
                .find(|signer| signer.signer_id == token.payload.tsa.signer_fingerprint);
            if let Some(trusted_tsa) = trusted_tsa {
                let tsa_result = record.verify_tsa(Some(trusted_tsa))?;
                if tsa_result.valid && tsa_result.trusted {
                    (
                        tsa_result.timestamp.unwrap_or_else(|| record.timestamp().to_string()),
                        TimestampSourceV2::Tsa,
                    )
                } else {
                    untrusted_tsa_signers.push(expected.signer_id.clone());
                    uses_unattested_timestamp = true;
                    (record.timestamp().to_string(), TimestampSourceV2::SelfReported)
                }
            } else {
                untrusted_tsa_signers.push(expected.signer_id.clone());
                uses_unattested_timestamp = true;
                (record.timestamp().to_string(), TimestampSourceV2::SelfReported)
            }
        } else {
            uses_unattested_timestamp = true;
            (record.timestamp().to_string(), TimestampSourceV2::SelfReported)
        };

        signers.push(SignerOrderStatusV2 {
            signer_id: expected.signer_id.clone(),
            expected_position: position,
            has_signed: true,
            valid: Some(true),
            reason: None,
            effective_timestamp: Some(effective_timestamp.clone()),
            timestamp_source: Some(source),
        });
        if let Ok(timestamp) = effective_timestamp.parse::<Timestamp>() {
            considered.push((expected.signer_id.clone(), effective_timestamp, timestamp));
        }
    }

    let mut violations = Vec::new();
    let mut soft_tie_warnings = Vec::new();
    for left in 0..considered.len() {
        for right in (left + 1)..considered.len() {
            let (a_id, a_text, a_time) = &considered[left];
            let (b_id, b_text, b_time) = &considered[right];
            if a_time > b_time {
                violations.push(OrderViolationV2 {
                    earlier: a_id.clone(),
                    later: b_id.clone(),
                    earlier_timestamp: a_text.clone(),
                    later_timestamp: b_text.clone(),
                });
            } else if a_time == b_time {
                soft_tie_warnings.push(SoftTieWarningV2 {
                    a: a_id.clone(),
                    b: b_id.clone(),
                    timestamp: a_text.clone(),
                });
            }
        }
    }

    let seen_expected: HashSet<&str> = expected_order.iter().map(|entry| entry.signer_id.as_str()).collect();
    let unexpected_signers = if options.strict {
        envelope
            .signatures()
            .iter()
            .filter(|record| !seen_expected.contains(record.signer_id()))
            .map(|record| record.signer_id().to_string())
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let all_expected_signed = pending_signers.is_empty();
    let all_valid = invalid_signers.is_empty();
    let order_respected = violations.is_empty();
    let strict_satisfied = !options.strict || unexpected_signers.is_empty();
    let valid = all_expected_signed
        && all_valid
        && order_respected
        && strict_satisfied
        && integrity_valid
        && envelope_signatures_valid
        && file_content_valid;

    let reason = if !all_expected_signed {
        Some(format!("Missing signature(s) from: {}", pending_signers.join(", ")))
    } else if !all_valid {
        Some(format!("Invalid signature(s) from: {}", invalid_signers.join(", ")))
    } else if !strict_satisfied {
        Some(format!("Unexpected signer(s) present (strict mode): {}", unexpected_signers.join(", ")))
    } else if !order_respected {
        Some(format!(
            "Signing order violated: {}",
            violations
                .iter()
                .map(|violation| {
                    format!(
                        "\"{}\" expected before \"{}\" but signed after",
                        violation.earlier, violation.later
                    )
                })
                .collect::<Vec<_>>()
                .join("; ")
        ))
    } else if !integrity_valid {
        policy_integrity
            .reason
            .clone()
            .or_else(|| version_chain_integrity.reason.clone())
            .or_else(|| seal_integrity.reason.clone())
            .or_else(|| Some("V2 envelope integrity verification failed".into()))
    } else if !envelope_signatures_valid {
        Some(format!("Invalid envelope signature commitment(s): {}", invalid_envelope_signers.join(", ")))
    } else if !file_content_valid {
        file_content_reason.or_else(|| Some("Latest file content verification failed".into()))
    } else if !soft_tie_warnings.is_empty() {
        Some(format!(
            "All expected signatures are valid and in order, but {} pair(s) share an identical timestamp",
            soft_tie_warnings.len()
        ))
    } else {
        None
    };

    Ok(SignatureOrderResultV2 {
        valid,
        all_expected_signed,
        all_valid,
        order_respected,
        strict: options.strict,
        unexpected_signers,
        pending_signers,
        invalid_signers,
        violations,
        soft_tie_warnings,
        uses_unattested_timestamp,
        untrusted_tsa_signers,
        signers,
        integrity_valid,
        file_content_valid,
        latest_key_source,
        envelope_signatures_valid,
        invalid_envelope_signers,
        reason,
    })
}
