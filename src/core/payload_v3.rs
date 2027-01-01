//! Canonical deterministic-CBOR signing preimages for the logical V3 protocol.
//!
//! These builders are intentionally separate from the frozen V1/V2 JSON
//! builders. V3 hash values are represented as an algorithm identifier plus
//! native digest bytes, and signer fingerprints/public keys are byte strings.

use crate::core::cbor::deterministic::{encode_deterministic_cbor, DeterministicCborValue as CborValue};
use crate::core::constants::{
    MAX_ALGORITHM_ID_CHARS, MAX_CONTENT_TYPE_CHARS, MAX_SIGNATURE_ALGORITHMS_PER_RECORD, MAX_TIMESTAMP_CHARS,
};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{base64_to_bytes, bytes_to_base64, MajikHash, MajikHashJSON};
use crate::core::signature::SignatureHandlerRegistry;

/// Domain separator for V3 per-signer signature payloads.
pub const MAJIK_SIGNATURE_V3_DOMAIN: &str = "majik-signature-v3:";

/// Domain separator for immutable V3 signature-record attestation bytes.
pub const MAJIK_SIGNATURE_ATTESTATION_V3_DOMAIN: &str = "majik-signature-attestation-v3:";
/// Domain separator for V3 timestamp-authority signed payloads.
pub const MAJIK_TSA_V3_DOMAIN: &str = "majikah-tsa-v3:";
/// Domain separator for V3 timestamp-authority policy commitments.
pub const MAJIK_TSA_POLICY_V3_DOMAIN: &str = "majikah-tsa-policy-v3:";

fn canonical_tsa_field(value: &str, field: &str) -> MajikSignatureResult<()> {
    if value.trim().is_empty() || value.len() > crate::core::constants::MAX_TSA_FIELD_CHARS {
        return Err(MajikSignatureError::validation(
            format!("{field} must be a non-empty string within the configured TSA field limit"),
            Some(field),
        ));
    }
    Ok(())
}

fn canonical_tsa_timestamp(value: &str, field: &str) -> MajikSignatureResult<()> {
    if value.is_empty() || value.len() > MAX_TIMESTAMP_CHARS {
        return Err(MajikSignatureError::validation(
            format!("{field} must be a canonical ISO-8601 UTC timestamp"),
            Some(field),
        ));
    }
    let timestamp = value.parse::<jiff::Timestamp>().map_err(|error| {
        MajikSignatureError::validation_with_cause(
            format!("{field} must be a canonical ISO-8601 UTC timestamp"),
            Some(field),
            MajikSignatureError::with_cause("Timestamp parsing failed", error),
        )
    })?;
    if crate::core::time::to_iso_string(timestamp) != value {
        return Err(MajikSignatureError::validation(
            format!("{field} must be a canonical ISO-8601 UTC timestamp"),
            Some(field),
        ));
    }
    Ok(())
}

fn tsa_fingerprint(value: &str, field: &str) -> MajikSignatureResult<Vec<u8>> {
    canonical_base64(value, field, 32)
}

/// Build the TSA-excluded canonical signature-record attestation preimage.
///
/// This is distinct from the chain hash: it has its own domain and is used
/// only when a TSA requests proof that a particular immutable record existed.
pub fn build_signature_attestation_bytes_v3(
    record: &crate::protocol::v3::types::MajikSignatureV3JSON,
) -> MajikSignatureResult<Vec<u8>> {
    if record.version != 3 || record.payload_version != 3 {
        return Err(MajikSignatureError::validation(
            "V3 signature attestation requires a V3 record",
            Some("version"),
        ));
    }
    let model = crate::protocol::v3::signature::signature_record_to_cbor_value(record)?;
    let body = encode_deterministic_cbor(&model).map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to encode V3 signature attestation", error)
    })?;
    let mut output =
        Vec::with_capacity(MAJIK_SIGNATURE_ATTESTATION_V3_DOMAIN.len().saturating_add(body.len()));
    output.extend_from_slice(MAJIK_SIGNATURE_ATTESTATION_V3_DOMAIN.as_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

/// Build the domain-separated V3 timestamp policy commitment preimage.
pub fn build_timestamp_policy_payload_v3(
    policy: &crate::protocol::v3::types::MajikTimestampPolicyV3,
) -> MajikSignatureResult<Vec<u8>> {
    if policy.version != 3 {
        return Err(MajikSignatureError::validation(
            "V3 timestamp policy version must be 3",
            Some("version"),
        ));
    }
    canonical_tsa_field(&policy.tsa_id, "tsaId")?;
    let signer_id = tsa_fingerprint(&policy.signer_id, "policy.signerId")?;
    if policy.algorithms.is_empty() || policy.algorithms.len() > MAX_SIGNATURE_ALGORITHMS_PER_RECORD {
        return Err(MajikSignatureError::validation(
            "V3 timestamp policy must contain a bounded non-empty algorithm set",
            Some("algorithms"),
        ));
    }
    let mut algorithms = SignatureHandlerRegistry::resolve(&policy.algorithms)?;
    algorithms.sort();
    if algorithms.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(MajikSignatureError::validation(
            "V3 timestamp policy algorithms must be unique",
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
        MajikSignatureError::serialization_with_cause("Unable to encode V3 timestamp policy", error)
    })?;
    let mut output = Vec::with_capacity(MAJIK_TSA_POLICY_V3_DOMAIN.len().saturating_add(body.len()));
    output.extend_from_slice(MAJIK_TSA_POLICY_V3_DOMAIN.as_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

/// Build the canonical domain-separated V3 timestamp-authority signing preimage.
pub fn build_tsa_canonical_bytes_v3(
    payload: &crate::protocol::v3::types::MajikTSAPayloadV3,
) -> MajikSignatureResult<Vec<u8>> {
    canonical_tsa_field(&payload.request_id, "payload.requestId")?;
    canonical_tsa_timestamp(&payload.timestamp, "payload.timestamp")?;
    if let Some(accuracy) = payload.accuracy_ms {
        if accuracy > 86_400_000 {
            return Err(MajikSignatureError::validation(
                "V3 TSA accuracyMs must be between 0 and 86400000",
                Some("accuracyMs"),
            ));
        }
    }
    let digest = MajikHash::from_json(&MajikHashJSON {
        alg: payload.digest.alg.clone(),
        hash: payload.digest.hash.clone(),
    })
    .map_err(|error| {
        MajikSignatureError::validation_with_cause(
            "V3 TSA digest must be a valid algorithm-tagged digest",
            Some("digest"),
            error,
        )
    })?
    .to_cbor();
    let nonce = tsa_fingerprint(&payload.nonce, "payload.nonce")?;
    let tsa_fingerprint_bytes =
        tsa_fingerprint(&payload.tsa.signer_fingerprint, "payload.tsa.signerFingerprint")?;
    canonical_tsa_field(&payload.tsa.id, "payload.tsa.id")?;
    if let Some(policy_id) = payload.tsa.policy_id.as_deref() {
        canonical_tsa_field(policy_id, "payload.tsa.policyId")?;
    }
    let mut fields = vec![
        ("version".to_string(), CborValue::Integer(3)),
        ("requestId".to_string(), CborValue::Text(payload.request_id.clone())),
        (
            "digest".to_string(),
            CborValue::Map(vec![
                ("alg".to_string(), CborValue::Text(digest.alg)),
                ("hash".to_string(), CborValue::Bytes(digest.hash)),
                (
                    "scope".to_string(),
                    CborValue::Text(
                        match payload.digest.scope {
                            crate::protocol::v3::types::TSADigestScopeV3::Content => "content",
                            crate::protocol::v3::types::TSADigestScopeV3::Signature => "signature",
                        }
                        .to_string(),
                    ),
                ),
            ]),
        ),
        ("nonce".to_string(), CborValue::Bytes(nonce)),
        ("timestamp".to_string(), CborValue::Text(payload.timestamp.clone())),
    ];
    if let Some(accuracy) = payload.accuracy_ms {
        fields.push(("accuracyMs".to_string(), CborValue::Integer(accuracy as i64)));
    }
    let mut tsa_fields = vec![
        ("id".to_string(), CborValue::Text(payload.tsa.id.clone())),
        ("signerFingerprint".to_string(), CborValue::Bytes(tsa_fingerprint_bytes)),
    ];
    if let Some(policy_id) = &payload.tsa.policy_id {
        tsa_fields.push(("policyId".to_string(), CborValue::Text(policy_id.clone())));
    }
    fields.push(("tsa".to_string(), CborValue::Map(tsa_fields)));
    let body = encode_deterministic_cbor(&CborValue::Map(fields)).map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to encode V3 timestamp payload", error)
    })?;
    let mut output = Vec::with_capacity(MAJIK_TSA_V3_DOMAIN.len().saturating_add(body.len()));
    output.extend_from_slice(MAJIK_TSA_V3_DOMAIN.as_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

/// A canonical key entry committed by the V3 signing payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadKeyEntryV3<'a> {
    /// Canonical signature algorithm/key identifier.
    pub id: &'a str,
    /// Base64-encoded raw public key bytes.
    pub public_key: &'a str,
}

/// Inputs committed by the canonical V3 signature payload.
#[derive(Debug, Clone, Copy)]
pub struct PayloadFieldsV3<'a> {
    /// Canonical Base64-encoded 32-byte Majik Key fingerprint.
    pub signer_id: &'a str,
    /// Signature algorithms selected for this signer.
    pub algorithms: &'a [String],
    /// Public keys corresponding exactly to the selected algorithm set.
    pub keys: &'a [PayloadKeyEntryV3<'a>],
    /// ISO-8601 signing timestamp.
    pub timestamp: &'a str,
    /// Algorithm-tagged content digest.
    pub content_hash: &'a MajikHashJSON,
    /// Advisory media type; V3 encodes an explicit CBOR null when absent.
    pub content_type: Option<&'a str>,
    /// Mandatory issuer-authenticated envelope policy commitment.
    pub policy_hash: &'a MajikHashJSON,
    /// Optional signature expiration timestamp.
    pub valid_until: Option<&'a str>,
    /// Optional version-chain digest.
    pub version_chain_hash: Option<&'a MajikHashJSON>,
    /// Optional session-context digest.
    pub session_context_hash: Option<&'a MajikHashJSON>,
    /// Optional hash of the immediately preceding immutable signature record.
    pub previous_signature_hash: Option<&'a MajikHashJSON>,
}

fn canonical_base64(value: &str, field: &str, expected_bytes: usize) -> MajikSignatureResult<Vec<u8>> {
    if value.is_empty() {
        return Err(MajikSignatureError::validation(
            format!("{field} must be a non-empty canonical Base64 string"),
            Some(field),
        ));
    }
    let bytes = base64_to_bytes(value)?;
    if bytes.len() != expected_bytes || bytes_to_base64(&bytes) != value {
        return Err(MajikSignatureError::validation(
            format!("{field} must use canonical Base64 encoding of exactly {expected_bytes} bytes"),
            Some(field),
        ));
    }
    Ok(bytes)
}

fn hash_to_cbor(value: &MajikHashJSON, field: &str) -> MajikSignatureResult<CborValue> {
    let hash = MajikHash::from_json(value)
        .map_err(|error| {
            MajikSignatureError::validation_with_cause(
                format!("{field} must be a valid algorithm-tagged digest"),
                Some(field),
                error,
            )
        })?
        .to_cbor();
    Ok(CborValue::Map(vec![
        ("alg".to_string(), CborValue::Text(hash.alg)),
        ("hash".to_string(), CborValue::Bytes(hash.hash)),
    ]))
}

fn optional_hash(
    entries: &mut Vec<(String, CborValue)>,
    key: &str,
    value: Option<&MajikHashJSON>,
) -> MajikSignatureResult<()> {
    if let Some(value) = value {
        entries.push((key.to_string(), hash_to_cbor(value, key)?));
    }
    Ok(())
}

/// Build the exact domain-separated bytes signed by every algorithm in a V3 record.
///
/// The payload schema and abbreviations are protocol-critical: version, signer
/// ID, algorithms, keys, timestamp, content type, content hash, policy hash,
/// and optional validity/version/session/predecessor commitments.
pub fn build_signing_payload_v3(fields: &PayloadFieldsV3<'_>) -> MajikSignatureResult<Vec<u8>> {
    if fields.timestamp.is_empty() || fields.timestamp.len() > MAX_TIMESTAMP_CHARS {
        return Err(MajikSignatureError::validation(
            "timestamp must be a non-empty bounded string",
            Some("timestamp"),
        ));
    }
    if fields.content_type.is_some_and(|value| value.len() > MAX_CONTENT_TYPE_CHARS) {
        return Err(MajikSignatureError::validation(
            "contentType exceeds the maximum supported length",
            Some("contentType"),
        ));
    }
    if fields.algorithms.is_empty() || fields.algorithms.len() > MAX_SIGNATURE_ALGORITHMS_PER_RECORD {
        return Err(MajikSignatureError::validation(
            format!(
                "V3 signature records must contain between 1 and {MAX_SIGNATURE_ALGORITHMS_PER_RECORD} algorithms"
            ),
            Some("algorithms"),
        ));
    }

    let signer_id = canonical_base64(fields.signer_id, "signerId", 32)?;

    let mut algorithms = fields.algorithms.to_vec();
    for algorithm in &algorithms {
        if algorithm.is_empty() || algorithm.len() > MAX_ALGORITHM_ID_CHARS {
            return Err(MajikSignatureError::validation(
                "algorithm identifiers must be non-empty bounded strings",
                Some("algorithms"),
            ));
        }
    }
    algorithms.sort();
    if algorithms.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(MajikSignatureError::validation("V3 algorithm IDs must be unique", Some("algorithms")));
    }

    let mut keys = fields.keys.to_vec();
    keys.sort_by(|left, right| left.id.cmp(right.id));
    if keys.len() != algorithms.len()
        || keys.iter().zip(algorithms.iter()).any(|(key, algorithm)| key.id != algorithm)
    {
        return Err(MajikSignatureError::validation(
            "V3 keys must match the sorted algorithm set exactly",
            Some("keys"),
        ));
    }

    let mut key_values = Vec::with_capacity(keys.len());
    for key in &keys {
        let info = SignatureHandlerRegistry::require(key.id)?;
        let public_key =
            canonical_base64(key.public_key, &format!("keys[{}].publicKey", key.id), info.public_key_bytes)?;
        key_values.push(CborValue::Map(vec![
            ("id".to_string(), CborValue::Text(key.id.to_string())),
            ("publicKey".to_string(), CborValue::Bytes(public_key)),
        ]));
    }

    let content_hash = hash_to_cbor(fields.content_hash, "contentHash")?;
    let policy_hash = hash_to_cbor(fields.policy_hash, "policyHash")?;

    let mut meta = vec![
        ("v".to_string(), CborValue::Integer(3)),
        ("id".to_string(), CborValue::Bytes(signer_id)),
        ("alg".to_string(), CborValue::Array(algorithms.into_iter().map(CborValue::Text).collect())),
        ("keys".to_string(), CborValue::Array(key_values)),
        ("ts".to_string(), CborValue::Text(fields.timestamp.to_string())),
        (
            "ct".to_string(),
            fields.content_type.map(|value| CborValue::Text(value.to_string())).unwrap_or(CborValue::Null),
        ),
        ("hash".to_string(), content_hash),
        ("ph".to_string(), policy_hash),
    ];

    if let Some(valid_until) = fields.valid_until {
        meta.push(("vu".to_string(), CborValue::Text(valid_until.to_string())));
    }
    optional_hash(&mut meta, "vch", fields.version_chain_hash)?;
    optional_hash(&mut meta, "sch", fields.session_context_hash)?;
    optional_hash(&mut meta, "psh", fields.previous_signature_hash)?;

    let body = encode_deterministic_cbor(&CborValue::Map(meta)).map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to encode V3 signing payload", error)
    })?;
    let mut output = Vec::with_capacity(MAJIK_SIGNATURE_V3_DOMAIN.len().saturating_add(body.len()));
    output.extend_from_slice(MAJIK_SIGNATURE_V3_DOMAIN.as_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}
