//! Request-bound V3 timestamp authority commitments and verification.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use jiff::Timestamp;
use majik_key::MajikKey;

use crate::core::algorithm_policy::{
    evaluate_signature_algorithm_policy, SignatureAlgorithmOperation, SignatureAlgorithmPolicyRequest,
};
use crate::core::cbor::deterministic::{encode_deterministic_cbor, DeterministicCborValue as CborValue};
use crate::core::constants::{MAX_SIGNATURE_ALGORITHMS_PER_RECORD, MAX_TSA_FIELD_CHARS};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{HashAlgorithmId, MajikHash, MajikHashJSON};
use crate::core::signature::SignatureHandlerRegistry;
use crate::core::time::{now_iso, parse_iso_millis, to_iso_string};
use crate::core::trust::{
    evaluate_signer_trust, IdentityTrustStatus, TrustEvaluationContext, TrustEvaluationStatus,
    TrustProviderRequest, TrustPurpose, TrustedKeyResolution, TrustedKeyStatus, TrustedSignerResolution,
};
use crate::core::validator::CoreSignatureValidator;
use crate::protocol::v3::signature::MajikSignatureRecordV3;
use crate::protocol::v3::types::{
    ExpectedSignerV3, MajikSignatureV3JSON, MajikTSAPayloadV3, MajikTSARequestV3, MajikTimestampPolicyV3,
    MajikTimestampV3, SignOptionsV3, SignTSAOptionsV3, TSADigestScopeV3, TSADigestV3, TSASignerIdentityV3,
    TSAVerificationOptionsV3, TSAVerificationResultV3,
};

type R<T> = MajikSignatureResult<T>;

/// Domain separator for V3 signature attestations used by TSA requests.
pub const MAJIK_SIGNATURE_ATTESTATION_V3_DOMAIN: &str = "majik-signature-attestation-v3:";
/// Domain separator for canonical V3 TSA payloads.
pub const MAJIK_TSA_V3_DOMAIN: &str = "majikah-tsa-v3:";
/// Domain separator for V3 TSA policy commitments.
pub const MAJIK_TSA_POLICY_V3_DOMAIN: &str = "majikah-tsa-policy-v3:";

fn bounded_text(value: &str, field: &str) -> R<()> {
    if value.is_empty() || value.len() > MAX_TSA_FIELD_CHARS || value.trim() != value {
        return Err(MajikSignatureError::validation(
            format!("{field} must be a non-empty bounded string without surrounding whitespace"),
            Some(field),
        ));
    }
    Ok(())
}

fn canonical_timestamp(value: &str, field: &str) -> R<i64> {
    CoreSignatureValidator::validate_timestamp_for_signing(value)?;
    let timestamp = value.parse::<Timestamp>().map_err(|error| {
        MajikSignatureError::validation_with_cause(
            format!("{field} must be a canonical UTC timestamp"),
            Some(field),
            MajikSignatureError::with_cause("Timestamp parsing failed", error),
        )
    })?;
    if to_iso_string(timestamp) != value {
        return Err(MajikSignatureError::validation(
            format!("{field} must use canonical UTC ISO-8601 form with millisecond precision"),
            Some(field),
        ));
    }
    parse_iso_millis(value).ok_or_else(|| {
        MajikSignatureError::validation(
            format!("{field} is outside the supported timestamp range"),
            Some(field),
        )
    })
}

fn canonical_bytes(value: &str, length: usize, field: &str) -> R<Vec<u8>> {
    let bytes = B64.decode(value).map_err(|error| {
        MajikSignatureError::validation_with_cause(
            format!("{field} must be canonical Base64 encoding of {length} bytes"),
            Some(field),
            MajikSignatureError::with_cause("Base64 decoding failed", error),
        )
    })?;
    if bytes.len() != length || B64.encode(&bytes) != value {
        return Err(MajikSignatureError::validation(
            format!("{field} must be canonical Base64 encoding of {length} bytes"),
            Some(field),
        ));
    }
    Ok(bytes)
}

fn digest_hash(digest: &TSADigestV3) -> R<MajikHash> {
    MajikHash::from_json(&MajikHashJSON { alg: digest.alg.clone(), hash: digest.hash.clone() })
}

fn hash_value(hash: &MajikHash) -> CborValue {
    let value = hash.to_cbor();
    CborValue::Map(vec![
        ("alg".to_string(), CborValue::Text(value.alg)),
        ("hash".to_string(), CborValue::Bytes(value.hash)),
    ])
}

fn digest_value(digest: &TSADigestV3) -> R<CborValue> {
    let hash = digest_hash(digest)?;
    let mut fields = match hash_value(&hash) {
        CborValue::Map(fields) => fields,
        _ => unreachable!(),
    };
    fields.push((
        "scope".to_string(),
        CborValue::Text(
            match digest.scope {
                TSADigestScopeV3::Content => "content",
                TSADigestScopeV3::Signature => "signature",
            }
            .to_string(),
        ),
    ));
    Ok(CborValue::Map(fields))
}

fn validate_request(request: &MajikTSARequestV3) -> R<()> {
    if request.version != 3 {
        return Err(MajikSignatureError::validation("V3 TSA request version must be 3", Some("version")));
    }
    bounded_text(&request.request_id, "requestId")?;
    canonical_timestamp(&request.signed_at, "signedAt")?;
    digest_hash(&request.digest)?;
    canonical_bytes(&request.nonce, 32, "nonce")?;
    Ok(())
}

fn validate_payload(payload: &MajikTSAPayloadV3) -> R<()> {
    bounded_text(&payload.request_id, "requestId")?;
    canonical_timestamp(&payload.timestamp, "timestamp")?;
    bounded_text(&payload.tsa.id, "tsa.id")?;
    canonical_bytes(&payload.nonce, 32, "nonce")?;
    canonical_bytes(&payload.tsa.signer_fingerprint, 32, "tsa.signerFingerprint")?;
    if let Some(policy_id) = &payload.tsa.policy_id {
        bounded_text(policy_id, "tsa.policyId")?;
    }
    if payload.accuracy_ms.is_some_and(|value| value > 86_400_000) {
        return Err(MajikSignatureError::validation(
            "V3 timestamp accuracyMs must be between 0 and 86400000",
            Some("accuracyMs"),
        ));
    }
    digest_hash(&payload.digest)?;
    Ok(())
}

/// Build the canonical V3 signature-attestation preimage; TSA metadata is excluded.
pub fn build_signature_attestation_payload_v3(record: &MajikSignatureV3JSON) -> R<Vec<u8>> {
    if record.version != 3 || record.payload_version != 3 {
        return Err(MajikSignatureError::validation(
            "V3 signature attestation requires a V3 record",
            Some("version"),
        ));
    }
    let mut unsigned_record = record.clone();
    unsigned_record.tsa = None;
    let model = crate::protocol::v3::signature::signature_record_to_cbor_value(&unsigned_record)?;
    let body = encode_deterministic_cbor(&model).map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to encode V3 signature attestation", error)
    })?;
    let mut output = Vec::with_capacity(MAJIK_SIGNATURE_ATTESTATION_V3_DOMAIN.len() + body.len());
    output.extend_from_slice(MAJIK_SIGNATURE_ATTESTATION_V3_DOMAIN.as_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

/// Build the canonical domain-separated V3 timestamp-authority policy commitment.
pub fn build_timestamp_policy_payload_v3(policy: &MajikTimestampPolicyV3) -> R<Vec<u8>> {
    if policy.version != 3 {
        return Err(MajikSignatureError::validation(
            "V3 timestamp policy version must be 3",
            Some("version"),
        ));
    }
    bounded_text(&policy.tsa_id, "tsaId")?;
    let signer_id = canonical_bytes(&policy.signer_id, 32, "signerId")?;
    let algorithms = SignatureHandlerRegistry::resolve(&policy.algorithms)?;
    if algorithms.is_empty()
        || algorithms.len() > MAX_SIGNATURE_ALGORITHMS_PER_RECORD
        || algorithms != policy.algorithms
    {
        return Err(MajikSignatureError::validation(
            "V3 timestamp policy algorithms must be non-empty, unique and sorted",
            Some("algorithms"),
        ));
    }
    let body = encode_deterministic_cbor(&CborValue::Map(vec![
        ("version".to_string(), CborValue::Integer(3)),
        ("tsaId".to_string(), CborValue::Text(policy.tsa_id.clone())),
        ("signerId".to_string(), CborValue::Bytes(signer_id)),
        ("algorithms".to_string(), CborValue::Array(algorithms.into_iter().map(CborValue::Text).collect())),
    ]))
    .map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to encode V3 TSA policy", error)
    })?;
    let mut output = Vec::with_capacity(MAJIK_TSA_POLICY_V3_DOMAIN.len() + body.len());
    output.extend_from_slice(MAJIK_TSA_POLICY_V3_DOMAIN.as_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

/// Build the canonical domain-separated V3 timestamp payload signed by a TSA.
pub fn build_tsa_canonical_bytes_v3(payload: &MajikTSAPayloadV3) -> R<Vec<u8>> {
    validate_payload(payload)?;
    let mut tsa = vec![
        ("id".to_string(), CborValue::Text(payload.tsa.id.clone())),
        (
            "signerFingerprint".to_string(),
            CborValue::Bytes(canonical_bytes(&payload.tsa.signer_fingerprint, 32, "signerFingerprint")?),
        ),
    ];
    if let Some(policy_id) = &payload.tsa.policy_id {
        tsa.push(("policyId".to_string(), CborValue::Text(policy_id.clone())));
    }
    let mut fields = vec![
        ("version".to_string(), CborValue::Integer(3)),
        ("requestId".to_string(), CborValue::Text(payload.request_id.clone())),
        ("digest".to_string(), digest_value(&payload.digest)?),
        ("nonce".to_string(), CborValue::Bytes(canonical_bytes(&payload.nonce, 32, "nonce")?)),
        ("timestamp".to_string(), CborValue::Text(payload.timestamp.clone())),
    ];
    if let Some(accuracy_ms) = payload.accuracy_ms {
        fields.push(("accuracyMs".to_string(), CborValue::Integer(accuracy_ms as i64)));
    }
    fields.push(("tsa".to_string(), CborValue::Map(tsa)));
    let body = encode_deterministic_cbor(&CborValue::Map(fields)).map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to encode V3 TSA canonical payload", error)
    })?;
    let mut output = Vec::with_capacity(MAJIK_TSA_V3_DOMAIN.len() + body.len());
    output.extend_from_slice(MAJIK_TSA_V3_DOMAIN.as_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

fn expected_signer(record: &MajikSignatureRecordV3) -> ExpectedSignerV3 {
    let json = record.to_json();
    ExpectedSignerV3 { signer_id: json.signer_id, keys: json.keys }
}

fn resolution_from_expected(expected: &ExpectedSignerV3) -> TrustedSignerResolution {
    TrustedSignerResolution {
        signer_id: expected.signer_id.clone(),
        identity_status: IdentityTrustStatus::Trusted,
        authorized_purposes: vec![TrustPurpose::TimestampAuthority],
        keys: expected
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
        source_id: Some("explicit-expected-tsa".to_string()),
    }
}

impl MajikTimestampV3 {
    /// Create the canonical V3 timestamp policy for a TSA key.
    pub fn policy_for_key(
        tsa_id: &str,
        key: &MajikKey,
        algorithms: Vec<String>,
    ) -> R<MajikTimestampPolicyV3> {
        bounded_text(tsa_id, "tsaId")?;
        let algorithms = SignatureHandlerRegistry::resolve(&algorithms)?;
        if algorithms.is_empty() || algorithms.len() > MAX_SIGNATURE_ALGORITHMS_PER_RECORD {
            return Err(MajikSignatureError::validation(
                "V3 TSA policy requires a non-empty bounded algorithm set",
                Some("algorithms"),
            ));
        }
        Ok(MajikTimestampPolicyV3 {
            version: 3,
            tsa_id: tsa_id.to_string(),
            signer_id: key.fingerprint().to_string(),
            algorithms,
        })
    }

    /// Build the asserted timestamp payload for an existing request.
    pub fn payload_for_request(
        request: &MajikTSARequestV3,
        tsa_id: &str,
        key: &MajikKey,
        timestamp: &str,
        accuracy_ms: Option<u64>,
        policy_id: Option<&str>,
    ) -> R<MajikTSAPayloadV3> {
        validate_request(request)?;
        canonical_timestamp(timestamp, "timestamp")?;
        bounded_text(tsa_id, "tsaId")?;
        if accuracy_ms.is_some_and(|value| value > 86_400_000) {
            return Err(MajikSignatureError::validation(
                "V3 timestamp accuracyMs must be between 0 and 86400000",
                Some("accuracyMs"),
            ));
        }
        if let Some(policy_id) = policy_id {
            bounded_text(policy_id, "policyId")?;
        }
        Ok(MajikTSAPayloadV3 {
            request_id: request.request_id.clone(),
            digest: request.digest.clone(),
            nonce: request.nonce.clone(),
            timestamp: timestamp.to_string(),
            accuracy_ms,
            tsa: TSASignerIdentityV3 {
                id: tsa_id.to_string(),
                signer_fingerprint: key.fingerprint().to_string(),
                policy_id: policy_id.map(str::to_string),
            },
        })
    }

    /// Issue a V3 timestamp token bound to the supplied request nonce and digest.
    pub fn sign(
        request: &MajikTSARequestV3,
        key: &MajikKey,
        tsa_id: &str,
        options: &SignTSAOptionsV3,
    ) -> R<Self> {
        if key.is_locked() {
            return Err(MajikSignatureError::key("MajikKey is locked. Call unlock() before TSA signing."));
        }
        validate_request(request)?;
        let timestamp = options.timestamp.clone().unwrap_or_else(now_iso);
        let timestamp_ms = canonical_timestamp(&timestamp, "timestamp")?;
        if timestamp_ms < canonical_timestamp(&request.signed_at, "request.signedAt")? {
            return Err(MajikSignatureError::validation(
                "V3 TSA timestamp must not precede request signedAt",
                Some("timestamp"),
            ));
        }
        let algorithms = options.algorithms.clone().unwrap_or_else(|| vec!["classic:ed25519".to_string()]);
        let policy = Self::policy_for_key(tsa_id, key, algorithms)?;
        let payload = Self::payload_for_request(
            request,
            tsa_id,
            key,
            &timestamp,
            options.accuracy_ms,
            options.policy_id.as_deref(),
        )?;
        let policy_payload = build_timestamp_policy_payload_v3(&policy)?;
        let hash_algorithm = options.hash_algorithm.unwrap_or(HashAlgorithmId::Sha256);
        let policy_hash = MajikHash::digest(&policy_payload, hash_algorithm);
        let canonical = build_tsa_canonical_bytes_v3(&payload)?;
        let sign_options = SignOptionsV3 {
            algorithms: Some(policy.algorithms.clone()),
            hash_algorithm: Some(hash_algorithm),
            content_type: None,
            timestamp: Some(timestamp),
            valid_until: None,
            policy_hash,
            version_chain_hash: None,
            session_context_hash: None,
            previous_signature_hash: None,
        };
        let signature = match options.algorithm_policy_provider.as_deref() {
            Some(provider) => MajikSignatureRecordV3::sign_with_algorithm_policy(
                &canonical,
                key,
                &sign_options,
                Some(provider),
            )?,
            None => MajikSignatureRecordV3::sign(&canonical, key, &sign_options)?,
        };
        let id = options.id.clone().unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        bounded_text(&id, "timestamp.id")?;
        Self::from_json(MajikTimestampV3 {
            version: 3,
            payload_version: 3,
            id,
            payload,
            policy,
            signature: Box::new(signature.to_json()),
        })
    }

    /// Parse and structurally validate a V3 timestamp token.
    pub fn from_json(input: MajikTimestampV3) -> R<Self> {
        if input.version != 3 || input.payload_version != 3 {
            return Err(MajikSignatureError::validation(
                "V3 timestamp and payload versions must both be 3",
                Some("version"),
            ));
        }
        bounded_text(&input.id, "timestamp.id")?;
        validate_payload(&input.payload)?;
        if input.policy.version != 3
            || input.policy.tsa_id != input.payload.tsa.id
            || input.policy.signer_id != input.payload.tsa.signer_fingerprint
        {
            return Err(MajikSignatureError::validation(
                "V3 timestamp policy identity does not match payload TSA identity",
                Some("policy"),
            ));
        }
        let algorithms = SignatureHandlerRegistry::resolve(&input.policy.algorithms)?;
        if algorithms.is_empty() || algorithms != input.policy.algorithms {
            return Err(MajikSignatureError::validation(
                "V3 timestamp policy algorithms must be non-empty, unique and sorted",
                Some("policy.algorithms"),
            ));
        }
        if input.signature.tsa.is_some() {
            return Err(MajikSignatureError::validation(
                "Nested V3 timestamp tokens are not permitted",
                Some("signature.tsa"),
            ));
        }
        let signature = MajikSignatureRecordV3::from_json((*input.signature).clone())?;
        if signature.signer_id() != input.payload.tsa.signer_fingerprint
            || signature.to_json().timestamp != input.payload.timestamp
            || signature.algorithms() != input.policy.algorithms
        {
            return Err(MajikSignatureError::validation(
                "V3 timestamp signature identity, timestamp or algorithms do not match policy",
                Some("signature"),
            ));
        }
        let policy_payload = build_timestamp_policy_payload_v3(&input.policy)?;
        let signature_policy_hash = signature.policy_hash()?;
        let expected_policy_hash = MajikHash::digest(&policy_payload, signature_policy_hash.alg());
        if !expected_policy_hash.equals(&signature_policy_hash) {
            return Err(MajikSignatureError::verification(
                "V3 timestamp signature does not authenticate its declared policy",
            ));
        }
        Ok(input)
    }

    /// Return a detached JSON snapshot of this token.
    pub fn to_json(&self) -> MajikTimestampV3 {
        self.clone()
    }

    /// Verify this timestamp token against a V3 signature record.
    pub fn verify_for_record(
        &self,
        record: &MajikSignatureRecordV3,
        options: &TSAVerificationOptionsV3,
    ) -> R<TSAVerificationResultV3> {
        let token = Self::from_json(self.clone())?;
        let declared_digest = digest_hash(&token.payload.digest)?;
        let expected_digest = match token.payload.digest.scope {
            TSADigestScopeV3::Content => record.content_hash()?,
            TSADigestScopeV3::Signature => {
                let bytes = build_signature_attestation_payload_v3(&record.to_json())?;
                MajikHash::digest(&bytes, declared_digest.alg())
            }
        };
        let base = TSAVerificationResultV3 {
            tsa_id: Some(token.payload.tsa.id.clone()),
            signer_id: Some(token.payload.tsa.signer_fingerprint.clone()),
            timestamp: Some(token.payload.timestamp.clone()),
            digest: Some(token.payload.digest.clone()),
            accuracy_ms: token.payload.accuracy_ms,
            ..Default::default()
        };
        if !expected_digest.equals(&declared_digest) {
            return Ok(TSAVerificationResultV3 {
                reason: Some("V3 TSA digest does not match the signature record".to_string()),
                ..base
            });
        }

        let mut request_matched = false;
        if let Some(request) = options.expected_request.as_ref() {
            validate_request(request)?;
            request_matched = request.request_id == token.payload.request_id
                && request.signed_at == record.to_json().timestamp
                && request.nonce == token.payload.nonce
                && request.digest.scope == token.payload.digest.scope
                && digest_hash(&request.digest)?.equals(&declared_digest);
            if !request_matched {
                return Ok(TSAVerificationResultV3 {
                    reason: Some(
                        "V3 TSA token does not match expected request ID, nonce, signedAt, scope or digest"
                            .to_string(),
                    ),
                    ..base
                });
            }
        }

        let now = options.now.unwrap_or_else(Timestamp::now);
        let now_ms = parse_iso_millis(&to_iso_string(now)).ok_or_else(|| {
            MajikSignatureError::validation("TSA verification time is outside supported range", Some("now"))
        })?;
        let timestamp_ms = canonical_timestamp(&token.payload.timestamp, "timestamp")?;
        let record_ms = canonical_timestamp(&record.to_json().timestamp, "record.timestamp")?;
        let age_ms = now_ms.saturating_sub(timestamp_ms);
        let future_skew = i64::try_from(options.max_future_skew_ms.unwrap_or(0)).unwrap_or(i64::MAX);
        let fresh = age_ms >= -future_skew
            && options.max_age_ms.is_none_or(|max_age| age_ms <= i64::try_from(max_age).unwrap_or(i64::MAX))
            && timestamp_ms >= record_ms;

        let signature = MajikSignatureRecordV3::from_json((*token.signature).clone())?;
        let expected_tsa = expected_signer(&signature);
        let canonical = build_tsa_canonical_bytes_v3(&token.payload)?;
        for algorithm in signature.algorithms() {
            let decision = evaluate_signature_algorithm_policy(
                &SignatureAlgorithmPolicyRequest {
                    algorithm,
                    operation: SignatureAlgorithmOperation::Verify,
                },
                options.algorithm_policy_provider.as_deref(),
            )?;
            if !decision.allowed {
                return Ok(TSAVerificationResultV3 {
                    request_matched,
                    fresh: true,
                    reason: decision.reason.or_else(|| Some("TSA algorithm is not permitted".to_string())),
                    ..base
                });
            }
        }
        let crypto = signature.verify(&canonical, &expected_tsa, Some(now))?;
        if !crypto.valid {
            return Ok(TSAVerificationResultV3 { request_matched, reason: crypto.reason, ..base });
        }
        if !fresh {
            return Ok(TSAVerificationResultV3 {
                cryptographically_valid: true,
                request_matched,
                fresh: false,
                reason: Some("V3 TSA token is stale or outside allowed future skew".to_string()),
                ..base
            });
        }

        let verification_time = to_iso_string(now);
        let trust_context = TrustEvaluationContext {
            signed_at: Some(token.payload.timestamp.clone()),
            verification_time: Some(verification_time.clone()),
        };
        let trust = if let Some(expected) = options.expected_tsa.as_ref() {
            evaluate_signer_trust(
                &expected_tsa,
                Some(&resolution_from_expected(expected)),
                TrustPurpose::TimestampAuthority,
                &trust_context,
            )?
        } else if let Some(provider) = options.trust_provider.as_deref() {
            let request = TrustProviderRequest {
                signer_id: expected_tsa.signer_id.clone(),
                purpose: TrustPurpose::TimestampAuthority,
                algorithms: signature.algorithms(),
                signed_at: Some(token.payload.timestamp.clone()),
                verification_time: Some(verification_time),
            };
            let resolution = provider.resolve_signer(&request)?;
            evaluate_signer_trust(
                &expected_tsa,
                resolution.as_ref(),
                TrustPurpose::TimestampAuthority,
                &trust_context,
            )?
        } else {
            evaluate_signer_trust(&expected_tsa, None, TrustPurpose::TimestampAuthority, &trust_context)?
        };
        let trusted = trust.status == TrustEvaluationStatus::Trusted;
        Ok(TSAVerificationResultV3 {
            valid: true,
            cryptographically_valid: true,
            trusted,
            request_matched,
            fresh: true,
            trust_evaluation: Some(trust),
            ..base
        })
    }
}
