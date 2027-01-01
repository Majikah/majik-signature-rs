//! Pure evaluation of caller-supplied signer identity and key lifecycle data.

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::signature::SignatureValidator;
use crate::core::time::parse_iso_millis;
use crate::protocol::v3::types::ExpectedSignerV3;

use super::types::{
    IdentityTrustStatus, TrustEvaluation, TrustEvaluationContext, TrustEvaluationStatus, TrustKeyEvaluation,
    TrustProvider, TrustProviderRequest, TrustPurpose, TrustReasonCode, TrustTimeDecision,
    TrustedKeyResolution, TrustedKeyStatus, TrustedSignerResolution,
};

const MAX_TRUST_KEYS: usize = 32;
const MAX_SOURCE_ID_CHARS: usize = 128;
const MAX_TIMESTAMP_CHARS: usize = 64;
const MAX_AUTHORIZED_PURPOSES: usize = 8;

type R<T> = MajikSignatureResult<T>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimeDecision {
    Valid,
    Invalid,
    Unknown,
}

fn canonical_timestamp(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_TIMESTAMP_CHARS {
        return false;
    }
    let Some(timestamp) = value.parse::<jiff::Timestamp>().ok() else {
        return false;
    };
    crate::core::time::to_iso_string(timestamp) == value
}

fn validate_time_range(start: Option<&str>, end: Option<&str>) -> bool {
    for value in [start, end].into_iter().flatten() {
        if !canonical_timestamp(value) {
            return false;
        }
    }
    match (start, end) {
        (Some(start), Some(end)) => parse_iso_millis(start) <= parse_iso_millis(end),
        _ => true,
    }
}

fn push_reason(reasons: &mut Vec<TrustReasonCode>, reason: TrustReasonCode) {
    if !reasons.contains(&reason) {
        reasons.push(reason);
    }
}

struct TrustEvaluationResultInput<'context, 'time> {
    status: TrustEvaluationStatus,
    identity_trusted: bool,
    authorized: bool,
    key_set_matched: bool,
    key_statuses: Vec<TrustKeyEvaluation>,
    reason_codes: Vec<TrustReasonCode>,
    context: &'context TrustEvaluationContext,
    source_id: Option<String>,
    time_evidence_required: bool,
    trusted_time: Option<&'time str>,
}

fn make_result(input: TrustEvaluationResultInput<'_, '_>) -> TrustEvaluation {
    TrustEvaluation {
        status: input.status,
        identity_trusted: input.identity_trusted,
        authorized: input.authorized,
        key_set_matched: input.key_set_matched,
        key_statuses: input.key_statuses,
        reason_codes: input.reason_codes,
        time_evidence_required: input.time_evidence_required,
        signed_at: input.context.signed_at.clone(),
        evaluated_at: input.context.verification_time.clone(),
        time_evidence_timestamp: input.trusted_time.map(str::to_string),
        source_id: input.source_id,
    }
}

fn authorization_time(
    resolution: &TrustedSignerResolution,
    context: &TrustEvaluationContext,
    trusted_time: Option<&str>,
) -> (TimeDecision, Option<TrustReasonCode>, bool) {
    let (start, end) =
        (resolution.authorization_valid_from.as_deref(), resolution.authorization_valid_until.as_deref());
    if start.is_none() && end.is_none() {
        return (TimeDecision::Valid, None, false);
    }
    let Some(signed_at) = trusted_time.or(context.signed_at.as_deref()) else {
        return (TimeDecision::Unknown, Some(TrustReasonCode::AuthorizationTimeUnknown), false);
    };
    let at = parse_iso_millis(signed_at).unwrap();
    if start.is_some_and(|value| at < parse_iso_millis(value).unwrap()) {
        return (TimeDecision::Invalid, Some(TrustReasonCode::AuthorizationNotYetValid), false);
    }
    if end.is_some_and(|value| at > parse_iso_millis(value).unwrap()) {
        return (TimeDecision::Invalid, Some(TrustReasonCode::AuthorizationExpired), false);
    }
    let expired_now = end.is_some_and(|value| {
        context
            .verification_time
            .as_deref()
            .is_none_or(|now| parse_iso_millis(now).unwrap() > parse_iso_millis(value).unwrap())
    });
    (TimeDecision::Valid, None, trusted_time.is_none() && expired_now)
}

fn key_time(
    key: &TrustedKeyResolution,
    context: &TrustEvaluationContext,
    trusted_time: Option<&str>,
) -> (TimeDecision, Option<TrustReasonCode>, bool) {
    if key.status == TrustedKeyStatus::Unknown {
        return (TimeDecision::Unknown, Some(TrustReasonCode::KeyStatusUnknown), false);
    }
    let lifecycle_time = trusted_time.or(context.signed_at.as_deref());
    if lifecycle_time.is_none()
        && (key.valid_from.is_some()
            || key.valid_until.is_some()
            || key.retired_at.is_some()
            || key.revoked_at.is_some())
    {
        return (TimeDecision::Unknown, Some(TrustReasonCode::KeyLifecycleTimeUnknown), false);
    }
    if let Some(at) = lifecycle_time.and_then(parse_iso_millis) {
        if key.valid_from.as_deref().is_some_and(|value| at < parse_iso_millis(value).unwrap()) {
            return (TimeDecision::Invalid, Some(TrustReasonCode::KeyNotYetValid), false);
        }
        if key.valid_until.as_deref().is_some_and(|value| at > parse_iso_millis(value).unwrap()) {
            return (TimeDecision::Invalid, Some(TrustReasonCode::KeyExpired), false);
        }
        if key.revoked_at.as_deref().is_some_and(|value| at >= parse_iso_millis(value).unwrap()) {
            return (TimeDecision::Invalid, Some(TrustReasonCode::KeyRevoked), false);
        }
        if key.retired_at.as_deref().is_some_and(|value| at >= parse_iso_millis(value).unwrap()) {
            return (TimeDecision::Invalid, Some(TrustReasonCode::KeyRetired), false);
        }
        if key.status == TrustedKeyStatus::Revoked {
            return if key.revoked_at.is_none() {
                (TimeDecision::Invalid, Some(TrustReasonCode::KeyRevoked), false)
            } else {
                (TimeDecision::Valid, None, trusted_time.is_none())
            };
        }
        if key.status == TrustedKeyStatus::Retired {
            return if key.retired_at.is_none() {
                (TimeDecision::Invalid, Some(TrustReasonCode::KeyRetired), false)
            } else {
                (TimeDecision::Valid, None, trusted_time.is_none())
            };
        }
        let expired_now = trusted_time.is_none()
            && key.valid_until.as_deref().is_some_and(|value| {
                context
                    .verification_time
                    .as_deref()
                    .is_none_or(|now| parse_iso_millis(now).unwrap() > parse_iso_millis(value).unwrap())
            });
        return (TimeDecision::Valid, None, expired_now);
    }
    match key.status {
        TrustedKeyStatus::Active => (TimeDecision::Valid, None, false),
        TrustedKeyStatus::Retired => (TimeDecision::Invalid, Some(TrustReasonCode::KeyRetired), false),
        TrustedKeyStatus::Revoked => (TimeDecision::Invalid, Some(TrustReasonCode::KeyRevoked), false),
        TrustedKeyStatus::Unknown => (TimeDecision::Unknown, Some(TrustReasonCode::KeyStatusUnknown), false),
    }
}

fn validate_resolution(resolution: &TrustedSignerResolution) -> R<()> {
    let fingerprint = B64.decode(&resolution.signer_id).map_err(|error| {
        MajikSignatureError::validation_with_cause(
            "Trust provider signerId must be canonical Base64 for 32 bytes",
            Some("signerId"),
            MajikSignatureError::with_cause("Base64 decoding failed", error),
        )
    })?;
    if fingerprint.len() != 32
        || B64.encode(&fingerprint) != resolution.signer_id
        || resolution.source_id.as_ref().is_some_and(|id| id.is_empty() || id.len() > MAX_SOURCE_ID_CHARS)
        || resolution.authorized_purposes.len() > MAX_AUTHORIZED_PURPOSES
        || resolution.keys.is_empty()
        || resolution.keys.len() > MAX_TRUST_KEYS
        || !validate_time_range(
            resolution.authorization_valid_from.as_deref(),
            resolution.authorization_valid_until.as_deref(),
        )
    {
        return Err(MajikSignatureError::validation(
            "Trust provider returned malformed or out-of-bounds signer resolution",
            Some("trustResolution"),
        ));
    }
    let mut purposes = Vec::new();
    for purpose in &resolution.authorized_purposes {
        if purposes.contains(purpose) {
            return Err(MajikSignatureError::validation(
                "Trust provider returned duplicate authorized purposes",
                Some("authorizedPurposes"),
            ));
        }
        purposes.push(*purpose);
    }
    let mut key_ids = BTreeSet::new();
    for (index, key) in resolution.keys.iter().enumerate() {
        if key.id.is_empty()
            || key.id.len() > 64
            || !key_ids.insert(key.id.as_str())
            || !validate_time_range(key.valid_from.as_deref(), key.valid_until.as_deref())
            || !key.retired_at.as_deref().is_none_or(canonical_timestamp)
            || !key.revoked_at.as_deref().is_none_or(canonical_timestamp)
        {
            return Err(MajikSignatureError::validation(
                format!("Trust provider returned malformed key resolution at index {index}"),
                Some("keys"),
            ));
        }
        SignatureValidator::validate_public_key(&key.id, &key.public_key, "trustResolution.keys.publicKey")?;
    }
    Ok(())
}

/// Evaluate signer identity, requested purpose and complete key lifecycle against caller-owned trust data.
///
/// The signed timestamp is an assertion, not trusted time. Historical acceptance
/// after retirement, revocation or expiry is reported as indeterminate until
/// the V3 TSA layer supplies independently verified trusted-time evidence.
pub fn evaluate_signer_trust(
    subject: &ExpectedSignerV3,
    resolution: Option<&TrustedSignerResolution>,
    purpose: TrustPurpose,
    context: &TrustEvaluationContext,
) -> R<TrustEvaluation> {
    evaluate_signer_trust_internal(subject, resolution, purpose, context, None)
}

/// Evaluate signer trust using a timestamp independently verified by a trusted TSA.
///
/// This value is used only for historical authorization and key-lifecycle
/// boundaries; the record's asserted signedAt remains separately visible.
pub fn evaluate_signer_trust_with_trusted_time(
    subject: &ExpectedSignerV3,
    resolution: Option<&TrustedSignerResolution>,
    purpose: TrustPurpose,
    context: &TrustEvaluationContext,
    trusted_time: &str,
) -> R<TrustEvaluation> {
    if !canonical_timestamp(trusted_time) {
        return Err(MajikSignatureError::validation(
            "Trusted time evidence must be canonical ISO-8601 UTC",
            Some("trustedTime"),
        ));
    }
    evaluate_signer_trust_internal(subject, resolution, purpose, context, Some(trusted_time))
}

fn evaluate_signer_trust_internal(
    subject: &ExpectedSignerV3,
    resolution: Option<&TrustedSignerResolution>,
    purpose: TrustPurpose,
    context: &TrustEvaluationContext,
    trusted_time: Option<&str>,
) -> R<TrustEvaluation> {
    for timestamp in [context.signed_at.as_deref(), context.verification_time.as_deref(), trusted_time]
        .into_iter()
        .flatten()
    {
        if !canonical_timestamp(timestamp) {
            return Err(MajikSignatureError::validation(
                "Trust evaluation timestamps must be canonical ISO-8601 UTC values",
                Some("trustContext"),
            ));
        }
    }
    let Some(resolution) = resolution else {
        return Ok(make_result(TrustEvaluationResultInput {
            status: TrustEvaluationStatus::Unknown,
            identity_trusted: false,
            authorized: false,
            key_set_matched: false,
            key_statuses: Vec::new(),
            reason_codes: vec![TrustReasonCode::ProviderNotFound],
            context,
            source_id: None,
            time_evidence_required: false,
            trusted_time,
        }));
    };
    if validate_resolution(resolution).is_err() {
        return Ok(make_result(TrustEvaluationResultInput {
            status: TrustEvaluationStatus::Unknown,
            identity_trusted: false,
            authorized: false,
            key_set_matched: false,
            key_statuses: Vec::new(),
            reason_codes: vec![TrustReasonCode::ProviderResponseInvalid],
            context,
            source_id: None,
            time_evidence_required: false,
            trusted_time,
        }));
    }

    let mut reasons = Vec::new();
    let identity_trusted = resolution.identity_status == IdentityTrustStatus::Trusted;
    if !identity_trusted {
        push_reason(
            &mut reasons,
            match resolution.identity_status {
                IdentityTrustStatus::Untrusted => TrustReasonCode::IdentityUntrusted,
                IdentityTrustStatus::Unknown => TrustReasonCode::IdentityUnknown,
                IdentityTrustStatus::Trusted => unreachable!(),
            },
        );
    }

    let purpose_authorized = resolution.authorized_purposes.contains(&purpose);
    let (authorization, authorization_reason, mut time_evidence_required) = if purpose_authorized {
        authorization_time(resolution, context, trusted_time)
    } else {
        (TimeDecision::Invalid, Some(TrustReasonCode::PurposeNotAuthorized), false)
    };
    let authorized = purpose_authorized && authorization == TimeDecision::Valid;
    if let Some(reason) = authorization_reason {
        push_reason(&mut reasons, reason);
    }
    if time_evidence_required {
        push_reason(&mut reasons, TrustReasonCode::SigningTimeNotAttested);
    }

    let mut resolved = BTreeMap::new();
    for key in &resolution.keys {
        resolved.insert(key.id.as_str(), key);
    }
    let mut key_set_matched =
        resolved.len() == subject.keys.len() && resolution.keys.len() == subject.keys.len();
    if resolution.signer_id != subject.signer_id {
        key_set_matched = false;
        push_reason(&mut reasons, TrustReasonCode::KeySetMismatch);
    }
    let mut key_statuses = Vec::with_capacity(subject.keys.len());
    for subject_key in &subject.keys {
        let Some(key) = resolved.get(subject_key.id.as_str()) else {
            key_set_matched = false;
            key_statuses.push(TrustKeyEvaluation {
                id: subject_key.id.clone(),
                status: TrustedKeyStatus::Unknown,
                valid_at_signing: TrustTimeDecision::Unknown,
            });
            continue;
        };
        if key.public_key != subject_key.public_key {
            key_set_matched = false;
            push_reason(&mut reasons, TrustReasonCode::KeySetMismatch);
        }
        let (time, reason, requires_time) = key_time(key, context, trusted_time);
        if let Some(reason) = reason {
            push_reason(&mut reasons, reason);
        }
        time_evidence_required |= requires_time;
        key_statuses.push(TrustKeyEvaluation {
            id: subject_key.id.clone(),
            status: key.status,
            valid_at_signing: match time {
                TimeDecision::Valid => TrustTimeDecision::Valid,
                TimeDecision::Invalid => TrustTimeDecision::Invalid,
                TimeDecision::Unknown => TrustTimeDecision::Unknown,
            },
        });
    }
    if time_evidence_required {
        push_reason(&mut reasons, TrustReasonCode::SigningTimeNotAttested);
    }
    if !key_set_matched {
        push_reason(&mut reasons, TrustReasonCode::KeySetMismatch);
    }

    let explicitly_untrusted = reasons.iter().any(|reason| {
        matches!(
            reason,
            TrustReasonCode::IdentityUntrusted
                | TrustReasonCode::PurposeNotAuthorized
                | TrustReasonCode::AuthorizationNotYetValid
                | TrustReasonCode::AuthorizationExpired
                | TrustReasonCode::KeySetMismatch
                | TrustReasonCode::KeyNotYetValid
                | TrustReasonCode::KeyExpired
                | TrustReasonCode::KeyRevoked
                | TrustReasonCode::KeyRetired
        )
    });
    let status = if explicitly_untrusted {
        TrustEvaluationStatus::Untrusted
    } else if !reasons.is_empty() {
        TrustEvaluationStatus::Unknown
    } else {
        TrustEvaluationStatus::Trusted
    };

    Ok(make_result(TrustEvaluationResultInput {
        status,
        identity_trusted,
        authorized,
        key_set_matched,
        key_statuses,
        reason_codes: reasons,
        context,
        source_id: resolution.source_id.clone(),
        time_evidence_required,
        trusted_time,
    }))
}

/// Resolve a signer through an explicitly supplied provider and evaluate its response.
pub fn resolve_signer_trust(
    subject: &ExpectedSignerV3,
    provider: &dyn TrustProvider,
    request: &TrustProviderRequest,
    context: &TrustEvaluationContext,
) -> R<TrustEvaluation> {
    if request.signer_id != subject.signer_id {
        return Err(MajikSignatureError::validation(
            "Trust provider request signerId must match the subject",
            Some("signerId"),
        ));
    }
    let resolution = provider.resolve_signer(request)?;
    evaluate_signer_trust(subject, resolution.as_ref(), request.purpose, context)
}
