//! Immutable V3 multi-signature envelope construction and structural validation.

use std::collections::BTreeSet;

use crate::protocol::v3::signature::{signature_record_from_cbor_value, MajikSignatureRecordV3};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use majik_key::MajikKey;

use crate::core::algorithm_policy::{
    evaluate_signature_algorithm_policy, SignatureAlgorithmOperation, SignatureAlgorithmPolicyRequest,
};
use crate::core::cbor::deterministic::{
    decode_deterministic_cbor, encode_deterministic_cbor, DeterministicCborValue as CborValue,
};
use crate::core::constants::{
    MAX_ENVELOPE_BYTES, MAX_SIGNATURES_PER_ENVELOPE, MAX_SIGNER_ID_CHARS, MJKSIG_CBOR_VERSION,
    MJKSIG_HEADER_LEN, MJKSIG_MAGIC, MJKSIG_MAGIC_LEN,
};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{HashAlgorithmId, HashValidator, MajikHash, MajikHashJSON};
use crate::core::trust::{
    evaluate_signer_trust, evaluate_signer_trust_with_trusted_time, IdentityTrustStatus,
    TrustEvaluationContext, TrustProviderRequest, TrustPurpose, TrustedKeyResolution, TrustedKeyStatus,
    TrustedSignerResolution,
};
use crate::core::validator::CoreSignatureValidator;
use crate::protocol::v3::policy::{
    assert_signer_authorized_v3, canonicalize_envelope_policy_v3, evaluate_policy_requirements_v3,
    hash_envelope_policy_v3, PolicyEvaluationOptionsV3,
};
use crate::protocol::v3::types::{
    EnvelopePolicyV3, EnvelopeSealV3, EnvelopeSignatureResultV3, EnvelopeVerificationV3, ExpectedSignerV3,
    MultiSigEnvelopeV3JSON, PolicyEvaluationV3, PolicyIntegrityV3, SealOptionsV3, SealVerificationV3,
    SignOptionsV3, SignerKeyEntryV3, SignerKeySourceV3, VerifyEnvelopeOptionsV3,
};

type R<T> = MajikSignatureResult<T>;

/// Domain separator for deterministic V3 envelope snapshot hashes.
pub const MAJIK_ENVELOPE_SNAPSHOT_V3_DOMAIN: &str = "majik-envelope-snapshot-v3:";
/// Domain separator for authenticated V3 envelope seal signatures.
pub const MAJIK_ENVELOPE_SEAL_V3_DOMAIN: &str = "majik-envelope-seal-v3:";
/// Content type identifying an authenticated V3 envelope-seal signature.
pub const V3_ENVELOPE_SEAL_CONTENT_TYPE: &str = "application/vnd.majikah.envelope-seal.v3";

/// Immutable V3 envelope containing an issuer-authenticated policy and ordered signature records.
///
/// Mutating operations return a new envelope value. Existing records are never
/// rewritten when a co-signer is appended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikSignatureEnvelopeV3 {
    policy: EnvelopePolicyV3,
    signatures: Vec<MajikSignatureRecordV3>,
    seal: Option<EnvelopeSealV3>,
}

fn json_value_to_cbor(
    value: serde_json::Value,
) -> R<crate::core::cbor::deterministic::DeterministicCborValue> {
    use crate::core::cbor::deterministic::DeterministicCborValue as CborValue;

    match value {
        serde_json::Value::Null => Ok(CborValue::Null),
        serde_json::Value::Bool(value) => Ok(CborValue::Bool(value)),
        serde_json::Value::Number(value) => {
            if let Some(integer) = value.as_i64() {
                Ok(CborValue::Integer(integer))
            } else if let Some(integer) = value.as_u64() {
                let integer = i64::try_from(integer).map_err(|error| {
                    MajikSignatureError::serialization_with_cause(
                        "V3 envelope snapshot integer exceeds the supported CBOR range",
                        error,
                    )
                })?;
                Ok(CborValue::Integer(integer))
            } else {
                Err(MajikSignatureError::validation(
                    "V3 envelope snapshot cannot contain floating-point values",
                    Some("snapshot"),
                ))
            }
        }
        serde_json::Value::String(value) => Ok(CborValue::Text(value)),
        serde_json::Value::Array(values) => {
            values.into_iter().map(json_value_to_cbor).collect::<R<Vec<_>>>().map(CborValue::Array)
        }
        serde_json::Value::Object(values) => values
            .into_iter()
            .map(|(key, value)| Ok((key, json_value_to_cbor(value)?)))
            .collect::<R<Vec<_>>>()
            .map(CborValue::Map),
    }
}

fn validate_canonical_seal_timestamp(timestamp: &str) -> R<()> {
    CoreSignatureValidator::validate_timestamp_for_signing(timestamp)?;
    let parsed = timestamp.parse::<jiff::Timestamp>().map_err(|error| {
        MajikSignatureError::validation_with_cause(
            "V3 seal timestamp must be a canonical UTC ISO-8601 timestamp",
            Some("timestamp"),
            MajikSignatureError::with_cause("Timestamp parsing failed", error),
        )
    })?;
    if crate::core::time::to_iso_string(parsed) != timestamp {
        return Err(MajikSignatureError::validation(
            "V3 seal timestamp must use canonical UTC ISO-8601 form with millisecond precision",
            Some("timestamp"),
        ));
    }
    Ok(())
}

/// Build the TypeScript-compatible domain-separated V3 envelope snapshot preimage.
///
/// The snapshot uses the canonical JSON envelope model and excludes the seal itself.
pub fn build_envelope_snapshot_payload_v3(
    policy: &EnvelopePolicyV3,
    signatures: &[MajikSignatureRecordV3],
) -> R<Vec<u8>> {
    let snapshot = MultiSigEnvelopeV3JSON {
        version: 3,
        alg: aggregate_algorithms(signatures),
        policy: canonicalize_envelope_policy_v3(policy)?,
        signatures: signatures.iter().map(MajikSignatureRecordV3::to_json).collect(),
        seal: None,
    };
    let snapshot_envelope =
        MajikSignatureEnvelopeV3 { policy: snapshot.policy, signatures: signatures.to_vec(), seal: None };
    let body = snapshot_envelope.to_cbor_bytes()?;
    let mut output = Vec::with_capacity(MAJIK_ENVELOPE_SNAPSHOT_V3_DOMAIN.len().saturating_add(body.len()));
    output.extend_from_slice(MAJIK_ENVELOPE_SNAPSHOT_V3_DOMAIN.as_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

/// Build the domain-separated V3 seal payload with native CBOR digest byte strings.
pub fn build_envelope_seal_payload_v3(
    snapshot_hash: &MajikHash,
    timestamp: &str,
    sealed_by: &str,
    policy_hash: &MajikHash,
) -> R<Vec<u8>> {
    use crate::core::cbor::deterministic::DeterministicCborValue as CborValue;

    validate_canonical_seal_timestamp(timestamp)?;
    let sealed_by_bytes = B64.decode(sealed_by).map_err(|error| {
        MajikSignatureError::validation_with_cause(
            "V3 seal fingerprint must be canonical Base64 for 32 bytes",
            Some("sealedBy"),
            MajikSignatureError::with_cause("Base64 decoding failed", error),
        )
    })?;
    if sealed_by_bytes.len() != 32 || B64.encode(&sealed_by_bytes) != sealed_by {
        return Err(MajikSignatureError::validation(
            "V3 seal fingerprint must be canonical Base64 for 32 bytes",
            Some("sealedBy"),
        ));
    }

    let snapshot = snapshot_hash.to_cbor();
    let policy = policy_hash.to_cbor();
    let model = CborValue::Map(vec![
        ("v".to_string(), CborValue::Integer(3)),
        (
            "snapshotHash".to_string(),
            CborValue::Map(vec![
                ("alg".to_string(), CborValue::Text(snapshot.alg)),
                ("hash".to_string(), CborValue::Bytes(snapshot.hash)),
            ]),
        ),
        ("timestamp".to_string(), CborValue::Text(timestamp.to_string())),
        ("sealedBy".to_string(), CborValue::Bytes(sealed_by_bytes)),
        (
            "policyHash".to_string(),
            CborValue::Map(vec![
                ("alg".to_string(), CborValue::Text(policy.alg)),
                ("hash".to_string(), CborValue::Bytes(policy.hash)),
            ]),
        ),
    ]);
    let body = encode_deterministic_cbor(&model).map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to encode V3 envelope seal payload", error)
    })?;
    let mut output = Vec::with_capacity(MAJIK_ENVELOPE_SEAL_V3_DOMAIN.len().saturating_add(body.len()));
    output.extend_from_slice(MAJIK_ENVELOPE_SEAL_V3_DOMAIN.as_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

fn signer_descriptor_matches(left: &ExpectedSignerV3, right: &ExpectedSignerV3) -> bool {
    if left.signer_id != right.signer_id || left.keys.len() != right.keys.len() {
        return false;
    }
    let mut left_keys = left.keys.clone();
    let mut right_keys = right.keys.clone();
    left_keys.sort_by(|a, b| a.id.cmp(&b.id));
    right_keys.sort_by(|a, b| a.id.cmp(&b.id));
    left_keys == right_keys
}

fn cbor_map_value<'a>(value: &'a CborValue, field: &str) -> R<&'a [(String, CborValue)]> {
    match value {
        CborValue::Map(entries) => Ok(entries),
        _ => Err(MajikSignatureError::validation(format!("{field} must be a CBOR map"), Some(field))),
    }
}

fn cbor_get<'a>(map: &'a [(String, CborValue)], field: &str, key: &str) -> R<&'a CborValue> {
    map.iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
        .ok_or_else(|| MajikSignatureError::validation(format!("{field}.{key} is required"), Some(field)))
}

fn cbor_text_value(value: &CborValue, field: &str) -> R<String> {
    match value {
        CborValue::Text(value) => Ok(value.clone()),
        _ => Err(MajikSignatureError::validation(format!("{field} must be CBOR text"), Some(field))),
    }
}

fn cbor_integer_value(value: &CborValue, field: &str) -> R<i64> {
    match value {
        CborValue::Integer(value) => Ok(*value),
        _ => Err(MajikSignatureError::validation(format!("{field} must be a CBOR integer"), Some(field))),
    }
}

fn reject_envelope_cbor_fields(map: &[(String, CborValue)], allowed: &[&str], field: &str) -> R<()> {
    if map.iter().any(|(key, _)| !allowed.contains(&key.as_str())) {
        return Err(MajikSignatureError::validation(
            format!("{field} contains unsupported CBOR fields"),
            Some(field),
        ));
    }
    Ok(())
}

fn cbor_to_json_value(value: &CborValue, field: &str) -> R<serde_json::Value> {
    match value {
        CborValue::Null => Ok(serde_json::Value::Null),
        CborValue::Bool(value) => Ok(serde_json::Value::Bool(*value)),
        CborValue::Integer(value) => Ok(serde_json::Value::Number((*value).into())),
        CborValue::Text(value) => Ok(serde_json::Value::String(value.clone())),
        CborValue::Bytes(_) => Err(MajikSignatureError::validation(
            format!("{field} must use JSON-compatible CBOR text values"),
            Some(field),
        )),
        CborValue::Array(values) => values
            .iter()
            .enumerate()
            .map(|(index, value)| cbor_to_json_value(value, &format!("{field}[{index}]")))
            .collect::<R<Vec<_>>>()
            .map(serde_json::Value::Array),
        CborValue::Map(values) => {
            let mut output = serde_json::Map::new();
            for (key, value) in values {
                output.insert(key.clone(), cbor_to_json_value(value, &format!("{field}.{key}"))?);
            }
            Ok(serde_json::Value::Object(output))
        }
    }
}

fn hash_from_envelope_cbor(value: &CborValue, field: &str) -> R<MajikHashJSON> {
    let map = cbor_map_value(value, field)?;
    reject_envelope_cbor_fields(map, &["alg", "hash"], field)?;
    if map.len() != 2 {
        return Err(MajikSignatureError::validation(
            format!("{field} must contain exactly alg and hash"),
            Some(field),
        ));
    }
    let alg = cbor_text_value(cbor_get(map, field, "alg")?, &format!("{field}.alg"))?;
    let hash = match cbor_get(map, field, "hash")? {
        CborValue::Bytes(value) => value.clone(),
        _ => {
            return Err(MajikSignatureError::validation(
                format!("{field}.hash must be a CBOR byte string"),
                Some(field),
            ))
        }
    };
    Ok(MajikHash::from_cbor(&crate::core::hash::MajikHashCBOR { alg, hash })?.to_json())
}

fn validate_fingerprint(value: &str, field: &str) -> R<()> {
    if value.is_empty() || value.len() > MAX_SIGNER_ID_CHARS {
        return Err(MajikSignatureError::validation(
            format!("{field} must be a non-empty bounded fingerprint"),
            Some(field),
        ));
    }
    let decoded = B64.decode(value).map_err(|error| {
        MajikSignatureError::validation_with_cause(
            format!("{field} must be canonical Base64 encoding of exactly 32 bytes"),
            Some(field),
            MajikSignatureError::with_cause("Base64 decoding failed", error),
        )
    })?;
    if decoded.len() != 32 || B64.encode(&decoded) != value {
        return Err(MajikSignatureError::validation(
            format!("{field} must be canonical Base64 encoding of exactly 32 bytes"),
            Some(field),
        ));
    }
    Ok(())
}

fn explicit_trust_resolution(expected: &ExpectedSignerV3, purpose: TrustPurpose) -> TrustedSignerResolution {
    TrustedSignerResolution {
        signer_id: expected.signer_id.clone(),
        identity_status: IdentityTrustStatus::Trusted,
        authorized_purposes: vec![purpose],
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
        source_id: Some("caller-expected-signers".to_string()),
    }
}

fn expected_signer(record: &MajikSignatureRecordV3) -> ExpectedSignerV3 {
    let json = record.to_json();
    ExpectedSignerV3 {
        signer_id: json.signer_id,
        keys: json
            .keys
            .into_iter()
            .map(|entry| SignerKeyEntryV3 { id: entry.id, public_key: entry.public_key })
            .collect(),
    }
}

fn aggregate_algorithms(signatures: &[MajikSignatureRecordV3]) -> Vec<String> {
    signatures
        .iter()
        .flat_map(MajikSignatureRecordV3::algorithms)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

impl MajikSignatureEnvelopeV3 {
    /// Create an empty V3 envelope from a canonical issuer-authenticated policy.
    pub fn empty(policy: EnvelopePolicyV3) -> R<Self> {
        Ok(Self { policy: canonicalize_envelope_policy_v3(&policy)?, signatures: Vec::new(), seal: None })
    }

    /// Return the logical envelope version.
    pub fn version(&self) -> u8 {
        3
    }

    /// Return a detached copy of the canonical issuer policy.
    pub fn policy(&self) -> EnvelopePolicyV3 {
        self.policy.clone()
    }

    /// Return the ordered immutable signature records.
    pub fn signatures(&self) -> &[MajikSignatureRecordV3] {
        &self.signatures
    }

    /// Return the sorted union of algorithms used by all signers.
    pub fn alg(&self) -> Vec<String> {
        aggregate_algorithms(&self.signatures)
    }

    /// Return the number of immutable signature records.
    pub fn signature_count(&self) -> usize {
        self.signatures.len()
    }

    /// Report whether an authenticated snapshot seal is present.
    pub fn is_sealed(&self) -> bool {
        self.seal.is_some()
    }

    /// Return a detached seal, if present.
    pub fn seal(&self) -> Option<EnvelopeSealV3> {
        self.seal.clone()
    }

    /// Compute the canonical policy digest used by V3 signature records.
    pub fn create_policy_hash(&self, algorithm: HashAlgorithmId) -> R<MajikHash> {
        hash_envelope_policy_v3(&self.policy, algorithm)
    }

    /// Check whether signer identity, exact key set and selected algorithms are authorized.
    pub fn assert_can_sign(&self, signer: &ExpectedSignerV3, algorithms: &[String]) -> R<()> {
        assert_signer_authorized_v3(&self.policy, signer, algorithms)
    }

    /// Return a new envelope with an authorized signer record appended.
    ///
    /// The issuer must sign first. Every later signer must commit to the
    /// immediately previous immutable record through previousSignatureHash.
    pub fn with_signature(&self, input: &MajikSignatureRecordV3) -> R<Self> {
        if self.is_sealed() {
            return Err(MajikSignatureError::validation(
                "A sealed V3 envelope cannot accept additional signatures",
                Some("seal"),
            ));
        }
        if self.signatures.len() > 1 && !self.has_authenticated_signing_order() {
            return Err(MajikSignatureError::validation(
                "Cannot extend a historical V3 envelope whose multi-signer order is not authenticated",
                Some("signatures"),
            ));
        }
        if self.signatures.len() >= MAX_SIGNATURES_PER_ENVELOPE {
            return Err(MajikSignatureError::validation(
                format!("V3 envelope cannot contain more than {MAX_SIGNATURES_PER_ENVELOPE} signatures"),
                Some("signatures"),
            ));
        }
        input.validate()?;
        if self.signatures.iter().any(|entry| entry.signer_id() == input.signer_id()) {
            return Err(MajikSignatureError::validation(
                "A V3 envelope cannot contain duplicate signer identities",
                Some("signatures"),
            ));
        }
        self.assert_can_sign(&expected_signer(input), &input.algorithms())?;

        if self.signatures.is_empty() {
            if input.previous_signature_hash()?.is_some() {
                return Err(MajikSignatureError::validation(
                    "The issuer first V3 signature must not contain previousSignatureHash",
                    Some("previousSignatureHash"),
                ));
            }
            if input.signer_id() != self.policy.issuer_signer_id {
                return Err(MajikSignatureError::verification(
                    "Only the recorded issuer may create the first V3 envelope signature",
                ));
            }
            if input.algorithms() != self.policy.issuer_algorithms {
                return Err(MajikSignatureError::validation(
                    "Issuer signature algorithm set does not match the V3 policy",
                    Some("algorithms"),
                ));
            }
        } else {
            let previous = self.signatures.last().expect("non-empty envelope has a last record");
            let expected_previous_hash = previous.hash_for_chain()?;
            let previous_hash = input.previous_signature_hash()?;
            if !previous_hash.as_ref().is_some_and(|hash| hash.equals(&expected_previous_hash)) {
                return Err(MajikSignatureError::verification(
                    "V3 co-signature does not commit to the immediately preceding signature record",
                ));
            }
            if input.signer_id() == self.policy.issuer_signer_id {
                return Err(MajikSignatureError::verification("The V3 policy issuer may only sign once"));
            }
            if !input.content_hash()?.equals(&self.signatures[0].content_hash()?) {
                return Err(MajikSignatureError::verification(
                    "Every V3 envelope signer must commit to the same content digest",
                ));
            }
        }

        let expected_policy_hash = self.create_policy_hash(input.policy_hash()?.alg())?;
        if !input.policy_hash()?.equals(&expected_policy_hash) {
            return Err(MajikSignatureError::verification(
                "Every V3 signer must authenticate the same canonical envelope policy hash",
            ));
        }

        let mut signatures = self.signatures.clone();
        signatures.push(input.clone());
        Ok(Self { policy: self.policy.clone(), signatures, seal: None })
    }

    /// Return a new immutable envelope carrying an authenticated snapshot seal.
    ///
    /// The sealer must be an existing participant and the seal is signed using
    /// that participant's exact recorded key set and algorithm profile.
    pub fn with_seal(&self, key: &MajikKey, options: &SealOptionsV3) -> R<Self> {
        if self.is_sealed() {
            return Err(MajikSignatureError::validation("V3 envelope is already sealed", Some("seal")));
        }
        let signer_record =
            self.signatures.iter().find(|entry| entry.signer_id() == key.fingerprint()).ok_or_else(|| {
                MajikSignatureError::verification(
                    "The V3 sealer must be one of the envelope's signed participants",
                )
            })?;
        if key.is_locked() {
            return Err(MajikSignatureError::key("MajikKey is locked. Call unlock() before sealing."));
        }
        let adapter = crate::core::signature::MajikKeySignatureAdapter::new(key);
        for entry in &signer_record.to_json().keys {
            let key_id = majik_key::KeyId::parse(&entry.id).ok_or_else(|| {
                MajikSignatureError::validation(
                    format!("Unsupported V3 sealer KeyId: {}", entry.id),
                    Some("keys"),
                )
            })?;
            let public_key = adapter.public_key(key_id)?;
            if crate::core::hash::bytes_to_base64(&public_key) != entry.public_key {
                return Err(MajikSignatureError::verification(
                    "Sealer key does not match the participant's signed public keys",
                ));
            }
        }

        let timestamp = options.timestamp.clone().unwrap_or_else(crate::core::time::now_iso);
        validate_canonical_seal_timestamp(&timestamp)?;
        let snapshot_algorithm = options.hash_algorithm.unwrap_or(HashAlgorithmId::Sha3_512);
        let snapshot_payload = build_envelope_snapshot_payload_v3(&self.policy, &self.signatures)?;
        let snapshot_hash = MajikHash::digest(&snapshot_payload, snapshot_algorithm);
        let policy_hash = signer_record.policy_hash()?;
        let seal_payload =
            build_envelope_seal_payload_v3(&snapshot_hash, &timestamp, key.fingerprint(), &policy_hash)?;
        let sign_options = SignOptionsV3 {
            algorithms: Some(signer_record.algorithms()),
            hash_algorithm: Some(options.hash_algorithm.unwrap_or(HashAlgorithmId::Sha256)),
            content_type: Some(V3_ENVELOPE_SEAL_CONTENT_TYPE.to_string()),
            timestamp: Some(timestamp.clone()),
            valid_until: None,
            policy_hash,
            version_chain_hash: None,
            session_context_hash: None,
            previous_signature_hash: None,
        };
        let seal_signature = MajikSignatureRecordV3::sign_with_algorithm_policy(
            &seal_payload,
            key,
            &sign_options,
            options.algorithm_policy_provider.as_deref(),
        )?;
        let seal = EnvelopeSealV3 {
            version: 3,
            timestamp,
            sealed_by: key.fingerprint().to_string(),
            snapshot_hash: snapshot_hash.to_json(),
            signature: Box::new(seal_signature.to_json()),
        };
        Ok(Self { policy: self.policy.clone(), signatures: self.signatures.clone(), seal: Some(seal) })
    }

    /// Verify the authenticated snapshot seal, reporting cryptographic validity and caller trust separately.
    ///
    /// If no expected sealer descriptor is supplied, cryptographic validity is
    /// sufficient for valid; trusted remains false.
    pub fn verify_seal(&self, expected_sealer: Option<&ExpectedSignerV3>) -> SealVerificationV3 {
        let Some(seal) = &self.seal else {
            return SealVerificationV3 {
                valid: false,
                cryptographically_valid: false,
                trusted: false,
                reason: Some("V3 envelope is not sealed".to_string()),
                ..Default::default()
            };
        };
        let failure = |reason: String| SealVerificationV3 {
            valid: false,
            cryptographically_valid: false,
            trusted: false,
            sealed_by: Some(seal.sealed_by.clone()),
            timestamp: Some(seal.timestamp.clone()),
            snapshot_hash: Some(seal.snapshot_hash.clone()),
            reason: Some(reason),
        };

        let snapshot_hash = match MajikHash::from_json(&seal.snapshot_hash) {
            Ok(value) => value,
            Err(error) => return failure(error.to_string()),
        };
        let snapshot_payload = match build_envelope_snapshot_payload_v3(&self.policy, &self.signatures) {
            Ok(value) => value,
            Err(error) => return failure(error.to_string()),
        };
        let computed = MajikHash::digest(&snapshot_payload, snapshot_hash.alg());
        if !computed.equals(&snapshot_hash) {
            return failure("V3 seal snapshot hash does not match the canonical envelope state".to_string());
        }

        let Some(participant) = self.signatures.iter().find(|entry| entry.signer_id() == seal.sealed_by)
        else {
            return failure("V3 sealer is not an authenticated envelope participant".to_string());
        };
        if seal.signature.signer_id != seal.sealed_by
            || seal.signature.timestamp != seal.timestamp
            || seal.signature.content_type.as_deref() != Some(V3_ENVELOPE_SEAL_CONTENT_TYPE)
        {
            return failure("V3 sealer is not an authenticated envelope participant".to_string());
        }
        let participant_policy_hash = match participant.policy_hash() {
            Ok(value) => value,
            Err(error) => return failure(error.to_string()),
        };
        let signed_policy_hash = match MajikHash::from_json(&seal.signature.policy_hash) {
            Ok(value) => value,
            Err(error) => return failure(error.to_string()),
        };
        if !participant_policy_hash.equals(&signed_policy_hash) {
            return failure(
                "V3 seal signature does not commit to the participant's issuer policy".to_string(),
            );
        }
        let payload = match build_envelope_seal_payload_v3(
            &snapshot_hash,
            &seal.timestamp,
            &seal.sealed_by,
            &participant_policy_hash,
        ) {
            Ok(value) => value,
            Err(error) => return failure(error.to_string()),
        };
        let expected = expected_signer(participant);
        let seal_record = match MajikSignatureRecordV3::from_json((*seal.signature).clone()) {
            Ok(value) => value,
            Err(error) => return failure(error.to_string()),
        };
        let verification = match seal_record.verify(&payload, &expected, None) {
            Ok(value) => value,
            Err(error) => return failure(error.to_string()),
        };
        let trusted =
            expected_sealer.is_some_and(|candidate| signer_descriptor_matches(candidate, &expected));
        let cryptographically_valid = verification.valid;
        SealVerificationV3 {
            valid: cryptographically_valid && expected_sealer.is_none_or(|_| trusted),
            cryptographically_valid,
            trusted,
            sealed_by: Some(seal.sealed_by.clone()),
            timestamp: Some(seal.timestamp.clone()),
            snapshot_hash: Some(seal.snapshot_hash.clone()),
            reason: if !cryptographically_valid {
                verification.reason
            } else if expected_sealer.is_some() && !trusted {
                Some("Caller-trusted sealer descriptor does not match the authenticated sealer".to_string())
            } else {
                None
            },
        }
    }

    /// Verify all V3 signature records while keeping cryptographic validity, caller trust,
    /// policy satisfaction, content verification, predecessor order and seal validity distinct.
    ///
    /// Embedded keys are used to check cryptographic signatures. They never establish
    /// caller trust; expected signer descriptors are compared independently.
    /// Verify all V3 signature records while keeping cryptographic validity,
    /// caller trust, algorithm lifecycle, policy satisfaction, content
    /// verification, predecessor order and seal validity separate.
    pub fn verify(&self, options: &VerifyEnvelopeOptionsV3) -> R<EnvelopeVerificationV3> {
        for (index, expected) in options.expected_signers.iter().enumerate() {
            if options.expected_signers[..index].iter().any(|prior| prior.signer_id == expected.signer_id) {
                return Err(MajikSignatureError::validation(
                    "expectedSigners must not contain duplicate signer identities",
                    Some("expectedSigners"),
                ));
            }
        }

        let policy_integrity = self.verify_policy_integrity();
        let expected_policy_hash_matches = if let Some(expected) = &options.expected_policy_hash {
            let pinned = MajikHash::from_json(expected)?;
            Some(self.create_policy_hash(pinned.alg())?.equals(&pinned))
        } else {
            None
        };
        let verification_time = options.now.unwrap_or_else(jiff::Timestamp::now);
        let verification_time_iso = crate::core::time::to_iso_string(verification_time);
        let trust_context = TrustEvaluationContext {
            signed_at: None,
            verification_time: Some(verification_time_iso.clone()),
        };

        let mut results = Vec::with_capacity(self.signatures.len());
        let mut verified_signer_ids = Vec::with_capacity(self.signatures.len());
        let mut trusted_signer_ids = Vec::with_capacity(self.signatures.len());
        for signature in &self.signatures {
            let embedded = expected_signer(signature);
            let record_json = signature.to_json();
            let timestamp_verification = if let Some(token) = record_json.tsa.as_deref() {
                let tsa_options = crate::protocol::v3::types::TSAVerificationOptionsV3 {
                    expected_tsa: options.expected_tsa.clone(),
                    trust_provider: options.trust_provider.clone(),
                    expected_request: None,
                    now: options.now,
                    max_age_ms: options.max_timestamp_age_ms,
                    max_future_skew_ms: options.max_timestamp_future_skew_ms,
                    algorithm_policy_provider: options.algorithm_policy_provider.clone(),
                };
                let verified = token.verify_for_record(signature, &tsa_options)?;
                Some(verified)
            } else {
                None
            };
            let trusted_time = timestamp_verification.as_ref().and_then(|timestamp| {
                let signature_scope = timestamp.digest.as_ref().is_some_and(|digest| {
                    digest.scope == crate::protocol::v3::types::TSADigestScopeV3::Signature
                });
                (timestamp.cryptographically_valid && timestamp.fresh && timestamp.trusted && signature_scope)
                    .then_some(timestamp.timestamp.as_deref())
                    .flatten()
            });

            let direct_expected = options
                .expected_signers
                .iter()
                .find(|candidate| candidate.signer_id == signature.signer_id());
            let signer_trust_context = TrustEvaluationContext {
                signed_at: Some(record_json.timestamp.clone()),
                verification_time: trust_context.verification_time.clone(),
            };
            let trust_evaluation = if let Some(candidate) = direct_expected {
                let resolution = explicit_trust_resolution(candidate, TrustPurpose::Signer);
                match trusted_time {
                    Some(time) => evaluate_signer_trust_with_trusted_time(
                        &embedded,
                        Some(&resolution),
                        TrustPurpose::Signer,
                        &signer_trust_context,
                        time,
                    )?,
                    None => evaluate_signer_trust(
                        &embedded,
                        Some(&resolution),
                        TrustPurpose::Signer,
                        &signer_trust_context,
                    )?,
                }
            } else if let Some(provider) = options.trust_provider.as_deref() {
                let request = TrustProviderRequest {
                    signer_id: signature.signer_id().to_string(),
                    purpose: TrustPurpose::Signer,
                    algorithms: signature.algorithms(),
                    signed_at: Some(record_json.timestamp),
                    verification_time: signer_trust_context.verification_time.clone(),
                };
                let resolution = provider.resolve_signer(&request)?;
                match trusted_time {
                    Some(time) => evaluate_signer_trust_with_trusted_time(
                        &embedded,
                        resolution.as_ref(),
                        TrustPurpose::Signer,
                        &signer_trust_context,
                        time,
                    )?,
                    None => evaluate_signer_trust(
                        &embedded,
                        resolution.as_ref(),
                        TrustPurpose::Signer,
                        &signer_trust_context,
                    )?,
                }
            } else {
                evaluate_signer_trust(&embedded, None, TrustPurpose::Signer, &signer_trust_context)?
            };
            let trusted = trust_evaluation.status == crate::core::trust::TrustEvaluationStatus::Trusted;

            let mut algorithm_policy = Vec::new();
            for algorithm in signature.algorithms() {
                let evaluation = evaluate_signature_algorithm_policy(
                    &SignatureAlgorithmPolicyRequest {
                        algorithm,
                        operation: SignatureAlgorithmOperation::Verify,
                    },
                    options.algorithm_policy_provider.as_deref(),
                )?;
                algorithm_policy.push(evaluation);
            }

            let mut verification = match &options.content {
                Some(content) => signature.verify(content, &embedded, options.now)?,
                None => signature.verify_commitment(&embedded, options.now)?,
            };
            if let Some(denied) = algorithm_policy.iter().find(|entry| !entry.allowed) {
                verification.valid = false;
                verification.reason = denied.reason.clone().or_else(|| {
                    Some(format!("Algorithm {} is not permitted for verification", denied.algorithm))
                });
            }
            verification.algorithm_policy = algorithm_policy
                .iter()
                .map(|entry| format!("{}:{}:{}", entry.algorithm, entry.status.as_str(), entry.allowed))
                .collect();

            if verification.valid {
                if let Some(signer_id) = verification.signer_id.clone() {
                    verified_signer_ids.push(signer_id.clone());
                    if trusted {
                        trusted_signer_ids.push(signer_id);
                    }
                }
            }

            results.push(EnvelopeSignatureResultV3 {
                verification,
                trusted,
                key_source: if trusted { SignerKeySourceV3::Caller } else { SignerKeySourceV3::Embedded },
                trust_evaluation,
                algorithm_policy,
                timestamp_verification,
            });
        }

        let policy_evaluation = evaluate_policy_requirements_v3(
            &self.policy,
            &verified_signer_ids,
            &trusted_signer_ids,
            &PolicyEvaluationOptionsV3 {
                required_signers: options.required_signers.clone(),
                quorum: options.quorum,
            },
        )?;

        let mut sealer_trust_evaluation = None;
        let seal_integrity = if let Some(seal) = &self.seal {
            if let Some(expected_sealer) = options.expected_sealer.as_ref() {
                let participant =
                    self.signatures.iter().find(|record| record.signer_id() == seal.sealed_by).ok_or_else(
                        || MajikSignatureError::verification("V3 seal signer is not an envelope participant"),
                    )?;
                let subject = expected_signer(participant);
                let context = TrustEvaluationContext {
                    signed_at: Some(seal.timestamp.clone()),
                    verification_time: trust_context.verification_time.clone(),
                };
                sealer_trust_evaluation = Some(evaluate_signer_trust(
                    &subject,
                    Some(&explicit_trust_resolution(expected_sealer, TrustPurpose::Sealer)),
                    TrustPurpose::Sealer,
                    &context,
                )?);
                self.verify_seal(Some(expected_sealer))
            } else if let Some(provider) = options.trust_provider.as_deref() {
                let participant =
                    self.signatures.iter().find(|record| record.signer_id() == seal.sealed_by).ok_or_else(
                        || MajikSignatureError::verification("V3 seal signer is not an envelope participant"),
                    )?;
                let subject = expected_signer(participant);
                let context = TrustEvaluationContext {
                    signed_at: Some(seal.timestamp.clone()),
                    verification_time: trust_context.verification_time.clone(),
                };
                let request = TrustProviderRequest {
                    signer_id: seal.sealed_by.clone(),
                    purpose: TrustPurpose::Sealer,
                    algorithms: participant.algorithms(),
                    signed_at: Some(seal.timestamp.clone()),
                    verification_time: context.verification_time.clone(),
                };
                let resolution = provider.resolve_signer(&request)?;
                let evaluation =
                    evaluate_signer_trust(&subject, resolution.as_ref(), TrustPurpose::Sealer, &context)?;
                let trusted = evaluation.status == crate::core::trust::TrustEvaluationStatus::Trusted;
                sealer_trust_evaluation = Some(evaluation);
                let mut result = self.verify_seal(None);
                result.trusted = trusted;
                if options.require_trusted_sealer && !trusted {
                    result.valid = false;
                    result.reason =
                        Some("V3 sealer is not caller-trusted for the sealer purpose".to_string());
                }
                result
            } else {
                self.verify_seal(None)
            }
        } else if options.require_sealed
            || options.require_trusted_sealer
            || options.expected_sealer.is_some()
        {
            SealVerificationV3 {
                valid: false,
                cryptographically_valid: false,
                trusted: false,
                reason: Some("V3 envelope is not sealed".to_string()),
                ..Default::default()
            }
        } else {
            SealVerificationV3 {
                valid: true,
                cryptographically_valid: true,
                trusted: true,
                ..Default::default()
            }
        };

        let timestamp_count = results.iter().filter(|entry| entry.timestamp_verification.is_some()).count();
        let trusted_timestamp_count = results
            .iter()
            .filter(|entry| {
                entry.timestamp_verification.as_ref().is_some_and(|timestamp| {
                    timestamp.valid
                        && timestamp.trusted
                        && timestamp.digest.as_ref().is_some_and(|digest| {
                            digest.scope == crate::protocol::v3::types::TSADigestScopeV3::Signature
                        })
                })
            })
            .count();
        let timestamp_trust_satisfied = timestamp_count > 0 && trusted_timestamp_count == timestamp_count;
        let trusted_signature_timestamp_count = results
            .iter()
            .filter(|entry| {
                entry.timestamp_verification.as_ref().is_some_and(|timestamp| {
                    timestamp.valid
                        && timestamp.cryptographically_valid
                        && timestamp.trusted
                        && timestamp.fresh
                        && timestamp.digest.as_ref().is_some_and(|digest| {
                            digest.scope == crate::protocol::v3::types::TSADigestScopeV3::Signature
                        })
                })
            })
            .count();

        let required_timestamps_valid = !options.require_trusted_timestamps
            || (timestamp_count == self.signatures.len()
                && trusted_signature_timestamp_count == self.signatures.len());
        let all_timestamps_cryptographically_valid = results.iter().all(|entry| {
            entry.timestamp_verification.as_ref().is_none_or(|timestamp| {
                timestamp.valid && timestamp.cryptographically_valid && timestamp.fresh
            })
        });

        let has_order_commitments =
            self.signatures.iter().any(|record| record.previous_signature_hash().ok().flatten().is_some());
        let signing_order_integrity = has_order_commitments.then(|| self.has_authenticated_signing_order());
        let signing_order_valid = signing_order_integrity != Some(false);
        let cryptographically_valid = !self.signatures.is_empty()
            && policy_integrity.valid
            && signing_order_valid
            && results.iter().all(|entry| entry.verification.valid)
            && all_timestamps_cryptographically_valid
            && seal_integrity.cryptographically_valid;

        let require_trusted_signers =
            options.require_trusted_signers.unwrap_or(!options.allow_embedded_signers);
        let trusted_valid =
            !require_trusted_signers || results.iter().all(|entry| entry.verification.valid && entry.trusted);
        let trusted_policy_valid = policy_evaluation.trusted_satisfied;
        let seal_trusted = !options.require_trusted_sealer || seal_integrity.trusted;
        let expected_policy_valid = expected_policy_hash_matches.unwrap_or(true);
        let required_seal_valid = !options.require_sealed || self.seal.is_some();

        let valid = cryptographically_valid
            && expected_policy_valid
            && policy_evaluation.satisfied
            && trusted_policy_valid
            && trusted_valid
            && seal_trusted
            && seal_integrity.valid
            && required_seal_valid
            && required_timestamps_valid;

        let reason = if self.signatures.is_empty() {
            Some("V3 envelope contains no signatures".to_string())
        } else if !policy_integrity.valid {
            policy_integrity.reason.clone()
        } else if expected_policy_hash_matches == Some(false) {
            Some("V3 envelope policy hash does not match the caller-pinned expectedPolicyHash".to_string())
        } else if signing_order_integrity == Some(false) {
            Some("V3 signature predecessor chain is invalid; the signed order of participants has been altered".to_string())
        } else if let Some(failed) = results.iter().find(|entry| !entry.verification.valid) {
            failed.verification.reason.clone()
        } else if !all_timestamps_cryptographically_valid {
            Some("An attached V3 TSA token failed cryptographic verification".to_string())
        } else if !policy_evaluation.satisfied {
            policy_evaluation.reason.clone()
        } else if !trusted_policy_valid {
            policy_evaluation.trusted_reason.clone().or_else(|| {
                Some(
                    "V3 required signers or quorum are not satisfied by caller-trusted identities"
                        .to_string(),
                )
            })
        } else if !trusted_valid {
            Some("One or more V3 signers are not caller-trusted".to_string())
        } else if options.require_trusted_timestamps && !required_timestamps_valid {
            Some(
                "Every V3 envelope participant requires a fresh, trusted signature-scope timestamp"
                    .to_string(),
            )
        } else if !seal_integrity.valid {
            seal_integrity.reason.clone()
        } else if !seal_trusted {
            Some("V3 seal is not caller-trusted".to_string())
        } else if !required_seal_valid {
            Some("V3 envelope is not sealed".to_string())
        } else {
            None
        };

        Ok(EnvelopeVerificationV3 {
            valid,
            cryptographically_valid,
            timestamp_trust_satisfied,
            timestamp_count,
            trusted_timestamp_count,
            content_verified: options.content.is_some(),
            verification_mode: if options.content.is_some() { "content" } else { "commitment" }.to_string(),
            trusted: !self.signatures.is_empty()
                && results.iter().all(|entry| entry.trusted)
                && seal_integrity.trusted,
            results,
            policy_integrity,
            policy_evaluation,
            seal_integrity,
            sealer_trust_evaluation,
            signing_order_integrity,
            expected_policy_hash_matches,
            reason,
        })
    }

    /// Verify issuer position, issuer profile and the common canonical policy commitment.
    ///
    /// This reports structural policy integrity; it does not establish signer
    /// trust or cryptographic validity.
    pub fn verify_policy_integrity(&self) -> PolicyIntegrityV3 {
        if self.signatures.is_empty() {
            return PolicyIntegrityV3 {
                valid: true,
                issuer_signer_id: Some(self.policy.issuer_signer_id.clone()),
                ..Default::default()
            };
        }
        if !self.signatures.iter().any(|entry| entry.signer_id() == self.policy.issuer_signer_id) {
            return PolicyIntegrityV3 {
                valid: false,
                issuer_signer_id: Some(self.policy.issuer_signer_id.clone()),
                reason: Some("The policy issuer's V3 signature is missing".into()),
                ..Default::default()
            };
        }
        if self.signatures[0].signer_id() != self.policy.issuer_signer_id {
            return PolicyIntegrityV3 {
                valid: false,
                issuer_signer_id: Some(self.policy.issuer_signer_id.clone()),
                reason: Some(
                    "The policy issuer's V3 signature must be the first record in the envelope".into(),
                ),
                ..Default::default()
            };
        }
        if self.signatures[0].algorithms() != self.policy.issuer_algorithms {
            return PolicyIntegrityV3 {
                valid: false,
                issuer_signer_id: Some(self.policy.issuer_signer_id.clone()),
                reason: Some("The issuer signature algorithm set does not match the committed policy".into()),
                ..Default::default()
            };
        }

        let first_hash = match self.signatures[0].policy_hash() {
            Ok(hash) => hash,
            Err(error) => {
                return PolicyIntegrityV3 {
                    valid: false,
                    issuer_signer_id: Some(self.policy.issuer_signer_id.clone()),
                    reason: Some(error.to_string()),
                    ..Default::default()
                }
            }
        };
        for signature in &self.signatures[1..] {
            match signature.policy_hash() {
                Ok(hash) if hash.equals(&first_hash) => {}
                _ => {
                    return PolicyIntegrityV3 {
                        valid: false,
                        issuer_signer_id: Some(self.policy.issuer_signer_id.clone()),
                        policy_hash: Some(first_hash.to_json()),
                        reason: Some("V3 co-signers do not share one policy commitment".into()),
                    }
                }
            }
        }
        match self.create_policy_hash(first_hash.alg()) {
            Ok(expected) if expected.equals(&first_hash) => PolicyIntegrityV3 {
                valid: true,
                issuer_signer_id: Some(self.policy.issuer_signer_id.clone()),
                policy_hash: Some(first_hash.to_json()),
                reason: None,
            },
            _ => PolicyIntegrityV3 {
                valid: false,
                issuer_signer_id: Some(self.policy.issuer_signer_id.clone()),
                policy_hash: Some(first_hash.to_json()),
                reason: Some("V3 policy hash does not match the canonical issuer policy".into()),
            },
        }
    }

    /// Check immediate-predecessor hashes for every record after the issuer.
    pub fn has_authenticated_signing_order(&self) -> bool {
        if self.signatures.is_empty() || self.signatures[0].previous_signature_hash().ok().flatten().is_some()
        {
            return false;
        }
        for index in 1..self.signatures.len() {
            let expected = match self.signatures[index - 1].hash_for_chain() {
                Ok(hash) => hash,
                Err(_) => return false,
            };
            let actual = match self.signatures[index].previous_signature_hash() {
                Ok(hash) => hash,
                Err(_) => return false,
            };
            if !actual.as_ref().is_some_and(|hash| hash.equals(&expected)) {
                return false;
            }
        }
        true
    }

    /// Evaluate required signers and quorum against separate verified and caller-trusted identities.
    pub fn evaluate_policy_requirements(
        &self,
        verified_signer_ids: &[String],
        trusted_signer_ids: &[String],
        options: &PolicyEvaluationOptionsV3,
    ) -> R<PolicyEvaluationV3> {
        evaluate_policy_requirements_v3(&self.policy, verified_signer_ids, trusted_signer_ids, options)
    }

    /// Serialize the envelope into its versioned JSON model.
    pub fn to_json(&self) -> MultiSigEnvelopeV3JSON {
        MultiSigEnvelopeV3JSON {
            version: 3,
            alg: self.alg(),
            policy: self.policy.clone(),
            signatures: self.signatures.iter().map(MajikSignatureRecordV3::to_json).collect(),
            seal: self.seal.clone(),
        }
    }

    /// Encode this envelope as its deterministic V3 CBOR wire model.
    ///
    /// Nested signature records and digest values use native CBOR byte strings;
    /// the issuer policy remains its canonical JSON-compatible model.
    pub fn to_cbor_bytes(&self) -> R<Vec<u8>> {
        let policy_json = serde_json::to_value(&self.policy).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Unable to serialize V3 issuer policy", error)
        })?;
        let policy = json_value_to_cbor(policy_json)?;
        let mut fields = vec![
            ("version".to_string(), CborValue::Integer(3)),
            ("alg".to_string(), CborValue::Array(self.alg().into_iter().map(CborValue::Text).collect())),
            ("policy".to_string(), policy),
            (
                "signatures".to_string(),
                CborValue::Array(
                    self.signatures
                        .iter()
                        .map(|record| {
                            let bytes = record.to_cbor_bytes()?;
                            decode_deterministic_cbor(&bytes).map_err(|error| {
                                MajikSignatureError::serialization_with_cause(
                                    "Unable to decode nested V3 signature record CBOR",
                                    error,
                                )
                            })
                        })
                        .collect::<R<Vec<_>>>()?,
                ),
            ),
        ];
        if let Some(seal) = &self.seal {
            let snapshot_hash = MajikHash::from_json(&seal.snapshot_hash)?.to_cbor();
            let signature = MajikSignatureRecordV3::from_json((*seal.signature).clone())?;
            let signature_value =
                decode_deterministic_cbor(&signature.to_cbor_bytes()?).map_err(|error| {
                    MajikSignatureError::serialization_with_cause(
                        "Unable to encode nested V3 seal signature",
                        error,
                    )
                })?;
            fields.push((
                "seal".to_string(),
                CborValue::Map(vec![
                    ("version".to_string(), CborValue::Integer(3)),
                    ("timestamp".to_string(), CborValue::Text(seal.timestamp.clone())),
                    ("sealedBy".to_string(), CborValue::Text(seal.sealed_by.clone())),
                    (
                        "snapshotHash".to_string(),
                        CborValue::Map(vec![
                            ("alg".to_string(), CborValue::Text(snapshot_hash.alg)),
                            ("hash".to_string(), CborValue::Bytes(snapshot_hash.hash)),
                        ]),
                    ),
                    ("signature".to_string(), signature_value),
                ]),
            ));
        }
        encode_deterministic_cbor(&CborValue::Map(fields)).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Unable to encode V3 envelope CBOR", error)
        })
    }

    /// Parse a deterministic-CBOR V3 envelope and validate its complete wire structure.
    pub fn from_cbor_bytes(input: &[u8]) -> R<Self> {
        if input.is_empty() || input.len() > MAX_ENVELOPE_BYTES {
            return Err(MajikSignatureError::validation(
                "V3 envelope CBOR must be non-empty and within the configured size limit",
                Some("envelope"),
            ));
        }
        let value = decode_deterministic_cbor(input).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Unable to decode V3 envelope CBOR", error)
        })?;
        let map = cbor_map_value(&value, "envelope")?;
        reject_envelope_cbor_fields(map, &["version", "alg", "policy", "signatures", "seal"], "envelope")?;
        if cbor_integer_value(cbor_get(map, "envelope", "version")?, "envelope.version")? != 3 {
            return Err(MajikSignatureError::validation(
                "V3 envelope CBOR version must be 3",
                Some("version"),
            ));
        }
        let algorithms = match cbor_get(map, "envelope", "alg")? {
            CborValue::Array(values) => values
                .iter()
                .map(|entry| cbor_text_value(entry, "envelope.alg").map(|s| s.to_string()))
                .collect::<R<Vec<_>>>()?,
            _ => {
                return Err(MajikSignatureError::validation("V3 envelope alg must be an array", Some("alg")))
            }
        };
        if algorithms.len() > 32 {
            return Err(MajikSignatureError::validation(
                "V3 envelope algorithm list exceeds the limit",
                Some("alg"),
            ));
        }
        let policy_value = cbor_to_json_value(cbor_get(map, "envelope", "policy")?, "envelope.policy")?;
        let policy: EnvelopePolicyV3 = serde_json::from_value(policy_value).map_err(|error| {
            MajikSignatureError::serialization_with_cause("V3 envelope policy CBOR model is malformed", error)
        })?;
        let signatures = match cbor_get(map, "envelope", "signatures")? {
            CborValue::Array(values) => values
                .iter()
                .map(|entry| {
                    let json = signature_record_from_cbor_value(entry)?;
                    MajikSignatureRecordV3::from_json(json)
                })
                .collect::<R<Vec<_>>>()?,
            _ => {
                return Err(MajikSignatureError::validation(
                    "V3 envelope signatures must be an array",
                    Some("signatures"),
                ))
            }
        };
        if signatures.len() > MAX_SIGNATURES_PER_ENVELOPE {
            return Err(MajikSignatureError::validation(
                "V3 envelope contains too many signatures",
                Some("signatures"),
            ));
        }
        let seal = map
            .iter()
            .find(|(key, _)| key == "seal")
            .map(|(_, value)| {
                let seal_map = cbor_map_value(value, "envelope.seal")?;
                reject_envelope_cbor_fields(
                    seal_map,
                    &["version", "timestamp", "sealedBy", "snapshotHash", "signature"],
                    "envelope.seal",
                )?;
                if cbor_integer_value(
                    cbor_get(seal_map, "envelope.seal", "version")?,
                    "envelope.seal.version",
                )? != 3
                {
                    return Err(MajikSignatureError::validation(
                        "V3 seal version must be 3",
                        Some("seal.version"),
                    ));
                }
                let timestamp =
                    cbor_text_value(cbor_get(seal_map, "envelope.seal", "timestamp")?, "seal.timestamp")?;
                let sealed_by =
                    cbor_text_value(cbor_get(seal_map, "envelope.seal", "sealedBy")?, "seal.sealedBy")?;
                let snapshot_hash = hash_from_envelope_cbor(
                    cbor_get(seal_map, "envelope.seal", "snapshotHash")?,
                    "seal.snapshotHash",
                )?;
                let signature_json =
                    signature_record_from_cbor_value(cbor_get(seal_map, "envelope.seal", "signature")?)?;
                let signature = MajikSignatureRecordV3::from_json(signature_json)?.to_json();
                Ok::<EnvelopeSealV3, MajikSignatureError>(EnvelopeSealV3 {
                    version: 3,
                    timestamp,
                    sealed_by,
                    snapshot_hash,
                    signature: Box::new(signature),
                })
            })
            .transpose()?;
        let json = MultiSigEnvelopeV3JSON {
            version: 3,
            alg: algorithms,
            policy,
            signatures: signatures.iter().map(MajikSignatureRecordV3::to_json).collect(),
            seal,
        };
        Self::from_json(json)
    }

    /// Encode the V3 CBOR payload inside the standard MJKSIG CBOR transport container.
    pub fn to_mjksig_bytes(&self) -> R<Vec<u8>> {
        let payload = self.to_cbor_bytes()?;
        if payload.is_empty() || payload.len() > MAX_ENVELOPE_BYTES {
            return Err(MajikSignatureError::serialization("V3 MJKSIG payload is empty or oversized"));
        }
        let payload_len = u32::try_from(payload.len()).map_err(|error| {
            MajikSignatureError::serialization_with_cause(
                "V3 MJKSIG payload length exceeds the container limit",
                error,
            )
        })?;
        let mut output = Vec::with_capacity(MJKSIG_HEADER_LEN.saturating_add(payload.len()));
        output.extend_from_slice(&MJKSIG_MAGIC);
        output.push(MJKSIG_CBOR_VERSION);
        output.push(0);
        output.extend_from_slice(&payload_len.to_be_bytes());
        output.extend_from_slice(&payload);
        Ok(output)
    }

    /// Parse a V3 MJKSIG CBOR container. The physical container version is
    /// independent from the inner logical V3 envelope version.
    pub fn from_mjksig_bytes(input: &[u8]) -> R<Self> {
        if input.len() < MJKSIG_HEADER_LEN
            || input.len() > MJKSIG_HEADER_LEN.saturating_add(MAX_ENVELOPE_BYTES)
        {
            return Err(MajikSignatureError::serialization("V3 MJKSIG container is truncated or oversized"));
        }
        if input[..MJKSIG_MAGIC_LEN] != MJKSIG_MAGIC {
            return Err(MajikSignatureError::serialization("Invalid MJKSIG magic prefix"));
        }
        if input[MJKSIG_MAGIC_LEN] != MJKSIG_CBOR_VERSION || input[MJKSIG_MAGIC_LEN + 1] != 0 {
            return Err(MajikSignatureError::validation(
                "V3 MJKSIG container must use CBOR transport version 2 and zero reserved flags",
                Some("containerVersion"),
            ));
        }
        let length_start = MJKSIG_MAGIC_LEN + 2;
        let declared =
            u32::from_be_bytes(input[length_start..length_start + 4].try_into().map_err(|error| {
                MajikSignatureError::serialization_with_cause("Invalid MJKSIG length header", error)
            })?) as usize;
        if declared == 0
            || declared > MAX_ENVELOPE_BYTES
            || declared != input.len().saturating_sub(MJKSIG_HEADER_LEN)
        {
            return Err(MajikSignatureError::serialization(
                "MJKSIG declared length does not match its exact payload",
            ));
        }
        Self::from_cbor_bytes(&input[MJKSIG_HEADER_LEN..])
    }

    /// Parse and structurally validate a V3 envelope JSON model.
    ///
    /// Semantic issuer-order and predecessor-chain failures remain inspectable
    /// through verifyPolicyIntegrity and hasAuthenticatedSigningOrder.
    pub fn from_json(input: MultiSigEnvelopeV3JSON) -> R<Self> {
        if input.version != 3 {
            return Err(MajikSignatureError::validation("V3 envelope version must be 3", Some("version")));
        }
        if input.alg.len() > 32 || input.signatures.len() > MAX_SIGNATURES_PER_ENVELOPE {
            return Err(MajikSignatureError::validation(
                "V3 envelope algorithms or signatures exceed configured limits",
                Some("signatures"),
            ));
        }
        let policy = canonicalize_envelope_policy_v3(&input.policy)?;
        let signatures =
            input.signatures.into_iter().map(MajikSignatureRecordV3::from_json).collect::<R<Vec<_>>>()?;

        let distinct_signers =
            signatures.iter().map(|record| record.signer_id().to_string()).collect::<BTreeSet<_>>();
        if distinct_signers.len() != signatures.len() {
            return Err(MajikSignatureError::validation(
                "V3 envelope signer identities must be unique",
                Some("signatures"),
            ));
        }

        let derived_algorithms = aggregate_algorithms(&signatures);
        if input.alg != derived_algorithms {
            return Err(MajikSignatureError::validation(
                "V3 envelope algorithm union does not match its signature records",
                Some("alg"),
            ));
        }

        for record in &signatures {
            assert_signer_authorized_v3(&policy, &expected_signer(record), &record.algorithms())?;
            let expected = hash_envelope_policy_v3(&policy, record.policy_hash()?.alg())?;
            if !record.policy_hash()?.equals(&expected) {
                return Err(MajikSignatureError::verification(
                    "Every V3 signer must authenticate the canonical issuer policy hash",
                ));
            }
        }

        if let Some(seal) = &input.seal {
            if seal.version != 3 {
                return Err(MajikSignatureError::validation(
                    "V3 seal version must be 3",
                    Some("seal.version"),
                ));
            }
            CoreSignatureValidator::validate_timestamp_for_signing(&seal.timestamp)?;
            validate_fingerprint(&seal.sealed_by, "seal.sealedBy")?;
            HashValidator::parse_json(&seal.snapshot_hash)?;
            let seal_signature = MajikSignatureRecordV3::from_json((*seal.signature).clone())?;
            if seal_signature.signer_id() != seal.sealed_by
                || seal_signature.to_json().timestamp != seal.timestamp
            {
                return Err(MajikSignatureError::validation(
                    "V3 seal signer and timestamp must match its signature record",
                    Some("seal"),
                ));
            }
            if !signatures.iter().any(|record| record.signer_id() == seal.sealed_by) {
                return Err(MajikSignatureError::validation(
                    "V3 envelope sealer must be one of its participants",
                    Some("seal.sealedBy"),
                ));
            }
        }

        Ok(Self { policy, signatures, seal: input.seal })
    }
}

impl crate::core::implementations::VersionedEnvelopeContract for MajikSignatureEnvelopeV3 {
    fn protocol_version(&self) -> crate::core::implementations::ProtocolVersion {
        crate::core::implementations::ProtocolVersion::V3
    }

    fn signature_count(&self) -> usize {
        self.signature_count()
    }

    fn algorithms(&self) -> Vec<String> {
        self.alg()
    }
}
