//! Immutable logical V3 signature-record runtime.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use jiff::Timestamp;
use majik_key::{KeyId, MajikKey};

use crate::core::cbor::deterministic::{
    decode_deterministic_cbor, encode_deterministic_cbor, DeterministicCborValue as CborValue,
};
use crate::core::constants::{MAX_SIGNATURE_ALGORITHMS_PER_RECORD, MAX_SIGNER_ID_CHARS};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{
    bytes_to_base64, HashAlgorithmId, HashValidator, MajikHash, MajikHashCBOR, MajikHashJSON,
};
use crate::core::payload_v3::{build_signing_payload_v3, PayloadFieldsV3, PayloadKeyEntryV3};
use crate::core::signature::{
    MajikKeySignatureAdapter, MajikSignatureHandler, SignatureHandlerRegistry, SignatureValidator,
};
use crate::core::time::now_iso;
use crate::core::validator::CoreSignatureValidator;
use crate::protocol::v3::types::{
    ExpectedSignerV3, MajikSignatureCompactV3JSON, MajikSignatureV3JSON, MajikTSAPayloadV3,
    MajikTimestampPolicyV3, MajikTimestampV3, SignOptionsV3, SignatureEntryV3, SignerKeyEntryV3,
    TSADigestScopeV3, TSADigestV3, TSASignerIdentityV3, VerificationResultV3,
};

type R<T> = MajikSignatureResult<T>;

fn resolve_key_id(algorithm: &str) -> R<KeyId> {
    SignatureHandlerRegistry::require(algorithm)?;
    KeyId::parse(algorithm).ok_or_else(|| {
        MajikSignatureError::validation(
            format!("No Majik Key identifier is registered for {algorithm}"),
            Some("algorithms"),
        )
    })
}

fn canonical_signer_fingerprint(value: &str, field: &str) -> R<Vec<u8>> {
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

fn signing_payload(record: &MajikSignatureV3JSON) -> R<Vec<u8>> {
    let algorithms = record.keys.iter().map(|entry| entry.id.clone()).collect::<Vec<_>>();
    let keys = record
        .keys
        .iter()
        .map(|entry| PayloadKeyEntryV3 { id: &entry.id, public_key: &entry.public_key })
        .collect::<Vec<_>>();
    build_signing_payload_v3(&PayloadFieldsV3 {
        signer_id: &record.signer_id,
        algorithms: &algorithms,
        keys: &keys,
        timestamp: &record.timestamp,
        content_hash: &record.content_hash,
        content_type: record.content_type.as_deref(),
        policy_hash: &record.policy_hash,
        valid_until: record.valid_until.as_deref(),
        version_chain_hash: record.version_chain_hash.as_ref(),
        session_context_hash: record.session_context_hash.as_ref(),
        previous_signature_hash: record.previous_signature_hash.as_ref(),
    })
}

/// Immutable V3 signature record with canonical-CBOR signing and trust-aware verification.
///
/// This type never upgrades or rewrites V1/V2 records. It is the first logical
/// V3 record runtime; timestamp, trust-provider and envelope operations remain
/// in their dedicated V3 modules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikSignatureRecordV3 {
    data: MajikSignatureV3JSON,
}

impl MajikSignatureRecordV3 {
    /// Sign non-empty content with a Majik Key and an explicit issuer policy hash.
    pub fn sign(content: &[u8], key: &MajikKey, options: &SignOptionsV3) -> R<Self> {
        CoreSignatureValidator::validate_content(content)?;
        let hash_algorithm = options.hash_algorithm.unwrap_or(HashAlgorithmId::Sha256);
        let content_hash = MajikHash::digest(content, hash_algorithm);
        Self::sign_digest(content_hash, key, options)
    }

    /// Sign content only when every requested algorithm is permitted by a caller policy.
    ///
    /// This method performs the policy check before accessing signing keys. The
    /// ordinary sign method remains available for applications without an
    /// external algorithm lifecycle provider.
    pub fn sign_with_algorithm_policy(
        content: &[u8],
        key: &MajikKey,
        options: &SignOptionsV3,
        provider: Option<&dyn crate::core::algorithm_policy::SignatureAlgorithmPolicyProvider>,
    ) -> R<Self> {
        let requested = options.algorithms.clone().unwrap_or_else(|| {
            crate::core::signature::DEFAULT_SIGNATURE_ALGORITHMS
                .iter()
                .map(|algorithm| algorithm.to_string())
                .collect()
        });
        let algorithms = SignatureHandlerRegistry::resolve(&requested)?;
        for algorithm in algorithms {
            let evaluation = crate::core::algorithm_policy::evaluate_signature_algorithm_policy(
                &crate::core::algorithm_policy::SignatureAlgorithmPolicyRequest {
                    algorithm,
                    operation: crate::core::algorithm_policy::SignatureAlgorithmOperation::Sign,
                },
                provider,
            )?;
            if !evaluation.allowed {
                return Err(MajikSignatureError::validation(
                    evaluation
                        .reason
                        .as_deref()
                        .unwrap_or("Signature algorithm is not permitted for signing"),
                    Some("algorithms"),
                ));
            }
        }
        Self::sign(content, key, options)
    }

    /// Sign an already-computed digest without hashing the original content again.
    pub fn sign_digest(content_hash: MajikHash, key: &MajikKey, options: &SignOptionsV3) -> R<Self> {
        if key.is_locked() {
            return Err(MajikSignatureError::key("MajikKey is locked. Call unlock() before signing."));
        }

        let requested = options.algorithms.clone().unwrap_or_else(|| {
            crate::core::signature::DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| id.to_string()).collect()
        });
        let algorithms = SignatureHandlerRegistry::resolve(&requested)?;
        if algorithms.is_empty() || algorithms.len() > MAX_SIGNATURE_ALGORITHMS_PER_RECORD {
            return Err(MajikSignatureError::validation(
                "V3 record must contain a non-empty bounded algorithm set",
                Some("algorithms"),
            ));
        }

        let timestamp = options.timestamp.clone().unwrap_or_else(now_iso);
        CoreSignatureValidator::validate_timestamp_for_signing(&timestamp)?;
        CoreSignatureValidator::validate_content_type(options.content_type.as_deref())?;
        CoreSignatureValidator::validate_valid_until(options.valid_until.as_deref())?;

        let signer_id = key.fingerprint().to_string();
        if signer_id.is_empty() || signer_id.len() > MAX_SIGNER_ID_CHARS {
            return Err(MajikSignatureError::validation(
                "MajikKey fingerprint is outside the supported length",
                Some("signerId"),
            ));
        }
        canonical_signer_fingerprint(&signer_id, "signerId")?;

        let adapter = MajikKeySignatureAdapter::new(key);
        let mut keys = Vec::with_capacity(algorithms.len());
        for algorithm in &algorithms {
            let key_id = resolve_key_id(algorithm)?;
            let public_key = adapter.public_key(key_id)?;
            SignatureValidator::validate_public_key_bytes(algorithm, &public_key, "publicKey")?;
            keys.push(SignerKeyEntryV3 { id: algorithm.clone(), public_key: bytes_to_base64(&public_key) });
        }
        keys.sort_by(|left, right| left.id.cmp(&right.id));

        let mut unsigned = MajikSignatureV3JSON {
            version: 3,
            payload_version: 3,
            signer_id,
            keys,
            content_hash: content_hash.to_json(),
            content_type: options.content_type.clone(),
            timestamp,
            signatures: Vec::with_capacity(algorithms.len()),
            policy_hash: options.policy_hash.to_json(),
            valid_until: options.valid_until.clone(),
            version_chain_hash: options.version_chain_hash.as_ref().map(MajikHash::to_json),
            session_context_hash: options.session_context_hash.as_ref().map(MajikHash::to_json),
            previous_signature_hash: options.previous_signature_hash.as_ref().map(MajikHash::to_json),
            tsa: None,
        };

        let payload = signing_payload(&unsigned)?;
        let mut signatures = Vec::with_capacity(algorithms.len());
        for algorithm in &algorithms {
            let key_id = resolve_key_id(algorithm)?;
            let private_key = adapter.private_key(key_id)?;
            // V3's application context defaults to the empty byte string. For
            // RFC 10073 composites this is encoded into the representative.
            let signature = MajikSignatureHandler::sign(algorithm, &payload, &private_key[..])?;
            signatures.push(SignatureEntryV3 { alg: algorithm.clone(), signature: B64.encode(&signature) });
        }
        signatures.sort_by(|left, right| left.alg.cmp(&right.alg));
        unsigned.signatures = signatures;
        Self::from_json(unsigned)
    }

    /// Construct and structurally validate a V3 JSON record.
    pub fn from_json(input: MajikSignatureV3JSON) -> R<Self> {
        validate_record_shape(&input)?;
        Ok(Self { data: input })
    }

    /// Return a detached JSON snapshot of this record.
    pub fn to_json(&self) -> MajikSignatureV3JSON {
        self.data.clone()
    }

    /// Encode this V3 signature record as its deterministic-CBOR wire representation.
    pub fn to_cbor_bytes(&self) -> R<Vec<u8>> {
        validate_record_shape(&self.data)?;
        let model = signature_record_to_cbor_value(&self.data)?;
        encode_deterministic_cbor(&model).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Unable to encode V3 signature record CBOR", error)
        })
    }

    /// Parse and validate one deterministic-CBOR V3 signature record.
    pub fn from_cbor_bytes(input: &[u8]) -> R<Self> {
        let value = decode_deterministic_cbor(input).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Unable to decode V3 signature record CBOR", error)
        })?;
        let model = signature_record_from_cbor_value(&value)?;
        Self::from_json(model)
    }

    /// Create a fresh nonce-bound TSA request for this signature record.
    pub fn build_tsa_request(
        &self,
        scope: crate::protocol::v3::types::TSADigestScopeV3,
        hash_algorithm: HashAlgorithmId,
    ) -> R<crate::protocol::v3::types::MajikTSARequestV3> {
        let digest = match scope {
            crate::protocol::v3::types::TSADigestScopeV3::Content => self.content_hash()?,
            crate::protocol::v3::types::TSADigestScopeV3::Signature => {
                let payload = crate::protocol::v3::tsa::build_signature_attestation_payload_v3(&self.data)?;
                MajikHash::digest(&payload, hash_algorithm)
            }
        };
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce).map_err(|error| {
            MajikSignatureError::with_cause("Unable to generate a V3 TSA request nonce", error)
        })?;
        Ok(crate::protocol::v3::types::MajikTSARequestV3 {
            version: 3,
            request_id: uuid::Uuid::new_v4().to_string(),
            digest: crate::protocol::v3::types::TSADigestV3 {
                alg: digest.alg().as_str().to_string(),
                hash: digest.to_json().hash,
                scope,
            },
            nonce: B64.encode(nonce),
            signed_at: self.data.timestamp.clone(),
        })
    }

    /// Return a new record with a validated V3 TSA token attached.
    pub fn with_tsa(
        &self,
        token: crate::protocol::v3::types::MajikTimestampV3,
        options: &crate::protocol::v3::types::TSAVerificationOptionsV3,
    ) -> R<Self> {
        if self.data.tsa.is_some() {
            return Err(MajikSignatureError::validation(
                "A V3 TSA token is already attached to this signature",
                Some("tsa"),
            ));
        }
        let parsed = MajikTimestampV3::from_json(token)?;
        let result = parsed.verify_for_record(self, options)?;
        if !result.valid {
            return Err(MajikSignatureError::verification(
                result.reason.as_deref().unwrap_or("V3 TSA token validation failed"),
            ));
        }
        let mut data = self.data.clone();
        data.tsa = Some(Box::new(parsed.to_json()));
        Self::from_json(data)
    }

    /// Verify the timestamp authority token attached to this V3 record.
    pub fn verify_tsa(
        &self,
        options: &crate::protocol::v3::types::TSAVerificationOptionsV3,
    ) -> R<crate::protocol::v3::types::TSAVerificationResultV3> {
        let Some(token) = &self.data.tsa else {
            return Ok(crate::protocol::v3::types::TSAVerificationResultV3 {
                valid: false,
                cryptographically_valid: false,
                trusted: false,
                request_matched: false,
                fresh: false,
                reason: Some("No V3 timestamp token is attached".to_string()),
                ..Default::default()
            });
        };
        MajikTimestampV3::from_json((**token).clone())?.verify_for_record(self, options)
    }

    /// Return the logical signature-record version.
    pub fn version(&self) -> u8 {
        self.data.version
    }

    /// Return the canonical signing-payload version.
    pub fn payload_version(&self) -> u8 {
        self.data.payload_version
    }

    /// Return the signer fingerprint.
    pub fn signer_id(&self) -> &str {
        &self.data.signer_id
    }

    /// Return the sorted signature algorithm identifiers.
    pub fn algorithms(&self) -> Vec<String> {
        self.data.signatures.iter().map(|entry| entry.alg.clone()).collect()
    }

    /// Return the validated content digest.
    pub fn content_hash(&self) -> R<MajikHash> {
        MajikHash::from_json(&self.data.content_hash)
    }

    /// Return the validated issuer-policy digest.
    pub fn policy_hash(&self) -> R<MajikHash> {
        MajikHash::from_json(&self.data.policy_hash)
    }

    /// Return the optional SignRoom participant/session context commitment.
    pub fn session_context_hash(&self) -> R<Option<MajikHash>> {
        self.data.session_context_hash.as_ref().map(MajikHash::from_json).transpose()
    }

    /// Return the optional immediate-predecessor commitment.
    pub fn previous_signature_hash(&self) -> R<Option<MajikHash>> {
        self.data.previous_signature_hash.as_ref().map(MajikHash::from_json).transpose()
    }

    /// Hash this immutable record for authenticated V3 signing-order linkage.
    ///
    /// TSA attachments are deliberately excluded from the chain preimage.
    pub fn hash_for_chain(&self) -> R<MajikHash> {
        let payload = signature_record_chain_payload(&self.data)?;
        Ok(MajikHash::digest(&payload, HashAlgorithmId::Sha256))
    }

    /// Return a compact record without embedded signer public keys.
    pub fn to_compact(&self) -> MajikSignatureCompactV3JSON {
        MajikSignatureCompactV3JSON {
            v: 3,
            payload_version: 3,
            signer_id: self.data.signer_id.clone(),
            content_hash: self.data.content_hash.clone(),
            content_type: self.data.content_type.clone(),
            timestamp: self.data.timestamp.clone(),
            signatures: self.data.signatures.clone(),
            policy_hash: self.data.policy_hash.clone(),
            valid_until: self.data.valid_until.clone(),
            version_chain_hash: self.data.version_chain_hash.clone(),
            session_context_hash: self.data.session_context_hash.clone(),
            previous_signature_hash: self.data.previous_signature_hash.clone(),
        }
    }

    /// Rehydrate a compact record only with a matching caller-supplied signer descriptor.
    pub fn from_compact(input: MajikSignatureCompactV3JSON, expected_signer: &ExpectedSignerV3) -> R<Self> {
        if input.v != 3 || input.payload_version != 3 {
            return Err(MajikSignatureError::validation(
                "Compact V3 record version and payloadVersion must both be 3",
                Some("version"),
            ));
        }
        if input.signer_id != expected_signer.signer_id {
            return Err(MajikSignatureError::verification(
                "Expected signer fingerprint does not match compact record signerId",
            ));
        }
        let mut keys = expected_signer.keys.clone();
        keys.sort_by(|left, right| left.id.cmp(&right.id));
        let signatures = input.signatures.clone();
        let data = MajikSignatureV3JSON {
            version: 3,
            payload_version: 3,
            signer_id: input.signer_id,
            keys,
            content_hash: input.content_hash,
            content_type: input.content_type,
            timestamp: input.timestamp,
            signatures,
            policy_hash: input.policy_hash,
            valid_until: input.valid_until,
            version_chain_hash: input.version_chain_hash,
            session_context_hash: input.session_context_hash,
            previous_signature_hash: input.previous_signature_hash,
            tsa: None,
        };
        Self::from_json(data)
    }

    /// Re-run bounded structural validation without verifying signer trust.
    pub fn validate(&self) -> R<()> {
        validate_record_shape(&self.data)
    }

    /// Verify the original content and all signatures against caller-supplied trusted keys.
    pub fn verify(
        &self,
        content: &[u8],
        expected_signer: &ExpectedSignerV3,
        now: Option<Timestamp>,
    ) -> R<VerificationResultV3> {
        let expected_hash = MajikHash::from_json(&self.data.content_hash)?;
        let actual_hash = MajikHash::digest(content, expected_hash.alg());
        if !expected_hash.equals(&actual_hash) {
            return Ok(self
                .invalid_result(Some("Content digest does not match the signed contentHash".into()), None));
        }
        self.verify_commitment(expected_signer, now)
    }

    /// Verify the signed digest commitment and all signatures without claiming to have original content.
    pub fn verify_commitment(
        &self,
        expected_signer: &ExpectedSignerV3,
        now: Option<Timestamp>,
    ) -> R<VerificationResultV3> {
        validate_record_shape(&self.data)?;
        if expected_signer.signer_id != self.data.signer_id {
            return Ok(self.invalid_result(
                Some("Caller-trusted signer fingerprint does not match signature signerId".into()),
                None,
            ));
        }
        canonical_signer_fingerprint(&expected_signer.signer_id, "expectedSigner.signerId")?;

        let mut trusted_keys = expected_signer.keys.clone();
        trusted_keys.sort_by(|left, right| left.id.cmp(&right.id));
        if trusted_keys != self.data.keys {
            return Ok(self.invalid_result(
                Some("Caller-supplied trusted public keys do not exactly match the V3 signer key set".into()),
                None,
            ));
        }

        let payload = signing_payload(&self.data)?;
        for entry in &self.data.signatures {
            let key = trusted_keys.iter().find(|key| key.id == entry.alg).ok_or_else(|| {
                MajikSignatureError::validation(
                    format!("Trusted signer has no public key for {}", entry.alg),
                    Some("keys"),
                )
            })?;
            let public_key =
                SignatureValidator::validate_public_key(&entry.alg, &key.public_key, "keys.publicKey")?;
            let signature =
                SignatureValidator::validate_signature(&entry.alg, &entry.signature, "signatures.signature")?;
            if !MajikSignatureHandler::verify(&entry.alg, &payload, &signature, &public_key)? {
                return Ok(self.invalid_result(Some(format!("Invalid {} signature", entry.alg)), None));
            }
        }

        if let Some(valid_until) = self.data.valid_until.as_deref() {
            let expiry = valid_until.parse::<Timestamp>().map_err(|error| {
                MajikSignatureError::validation_with_cause(
                    "validUntil must be a valid ISO 8601 timestamp",
                    Some("validUntil"),
                    MajikSignatureError::with_cause("Timestamp parse failed", error),
                )
            })?;
            let verification_time = now.unwrap_or_else(Timestamp::now);
            if verification_time > expiry {
                return Ok(
                    self.invalid_result(Some(format!("Signature expired at {valid_until}")), Some(true))
                );
            }
        }

        Ok(VerificationResultV3 {
            valid: true,
            signer_id: Some(self.data.signer_id.clone()),
            content_hash: Some(self.data.content_hash.clone()),
            policy_hash: Some(self.data.policy_hash.clone()),
            algorithms: Some(self.algorithms()),
            timestamp: self.data.timestamp.clone(),
            content_type: self.data.content_type.clone(),
            expired: Some(false),
            algorithm_policy: Vec::new(),
            reason: None,
        })
    }

    /// Verify a supplied digest against the record without claiming original-content verification.
    pub fn verify_digest(
        digest: &MajikHash,
        signature: &Self,
        expected_signer: &ExpectedSignerV3,
        now: Option<Timestamp>,
    ) -> R<VerificationResultV3> {
        let mut result = signature.verify_commitment(expected_signer, now)?;
        let signed_digest = signature.content_hash()?;
        if !signed_digest.equals(digest) {
            result.valid = false;
            result.reason = Some("Provided digest does not match the signature contentHash".into());
        }
        Ok(result)
    }

    fn invalid_result(&self, reason: Option<String>, expired: Option<bool>) -> VerificationResultV3 {
        VerificationResultV3 {
            valid: false,
            signer_id: Some(self.data.signer_id.clone()),
            content_hash: Some(self.data.content_hash.clone()),
            policy_hash: Some(self.data.policy_hash.clone()),
            algorithms: Some(self.algorithms()),
            timestamp: self.data.timestamp.clone(),
            content_type: self.data.content_type.clone(),
            expired,
            algorithm_policy: Vec::new(),
            reason,
        }
    }
}

/// Domain separator for immutable V3 signature-record predecessor hashes.
pub const MAJIK_SIGNATURE_CHAIN_V3_DOMAIN: &str = "majikah-signature-chain-v3:";

fn hash_to_chain_cbor(value: &MajikHashJSON, field: &str) -> R<CborValue> {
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

fn signature_record_chain_payload(record: &MajikSignatureV3JSON) -> R<Vec<u8>> {
    validate_record_shape(record)?;
    let signer_id = canonical_signer_fingerprint(&record.signer_id, "signerId")?;

    let mut keys = Vec::with_capacity(record.keys.len());
    for entry in &record.keys {
        let public_key =
            SignatureValidator::validate_public_key(&entry.id, &entry.public_key, "keys.publicKey")?;
        keys.push(CborValue::Map(vec![
            ("id".to_string(), CborValue::Text(entry.id.clone())),
            ("publicKey".to_string(), CborValue::Bytes(public_key)),
        ]));
    }

    let mut signatures = Vec::with_capacity(record.signatures.len());
    for entry in &record.signatures {
        let signature =
            SignatureValidator::validate_signature(&entry.alg, &entry.signature, "signatures.signature")?;
        signatures.push(CborValue::Map(vec![
            ("alg".to_string(), CborValue::Text(entry.alg.clone())),
            ("signature".to_string(), CborValue::Bytes(signature)),
        ]));
    }

    let mut fields = vec![
        ("version".to_string(), CborValue::Integer(3)),
        ("payloadVersion".to_string(), CborValue::Integer(3)),
        ("signerId".to_string(), CborValue::Bytes(signer_id)),
        ("keys".to_string(), CborValue::Array(keys)),
        ("contentHash".to_string(), hash_to_chain_cbor(&record.content_hash, "contentHash")?),
    ];
    if let Some(content_type) = &record.content_type {
        fields.push(("contentType".to_string(), CborValue::Text(content_type.clone())));
    }
    fields.push(("timestamp".to_string(), CborValue::Text(record.timestamp.clone())));
    fields.push(("signatures".to_string(), CborValue::Array(signatures)));
    fields.push(("policyHash".to_string(), hash_to_chain_cbor(&record.policy_hash, "policyHash")?));
    if let Some(valid_until) = &record.valid_until {
        fields.push(("validUntil".to_string(), CborValue::Text(valid_until.clone())));
    }
    if let Some(hash) = &record.version_chain_hash {
        fields.push(("versionChainHash".to_string(), hash_to_chain_cbor(hash, "versionChainHash")?));
    }
    if let Some(hash) = &record.session_context_hash {
        fields.push(("sessionContextHash".to_string(), hash_to_chain_cbor(hash, "sessionContextHash")?));
    }
    if let Some(hash) = &record.previous_signature_hash {
        fields
            .push(("previousSignatureHash".to_string(), hash_to_chain_cbor(hash, "previousSignatureHash")?));
    }

    let body = encode_deterministic_cbor(&CborValue::Map(fields)).map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to encode V3 signature chain preimage", error)
    })?;
    let mut output = Vec::with_capacity(MAJIK_SIGNATURE_CHAIN_V3_DOMAIN.len().saturating_add(body.len()));
    output.extend_from_slice(MAJIK_SIGNATURE_CHAIN_V3_DOMAIN.as_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

fn cbor_hash_value(hash: &MajikHashJSON, field: &str) -> R<CborValue> {
    let hash = MajikHash::from_json(hash)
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

fn cbor_map<'a>(value: &'a CborValue, field: &str) -> R<&'a [(String, CborValue)]> {
    match value {
        CborValue::Map(entries) => Ok(entries),
        _ => Err(MajikSignatureError::validation(format!("{field} must be a CBOR map"), Some(field))),
    }
}

fn cbor_field<'a>(map: &'a [(String, CborValue)], key: &str, field: &str) -> R<&'a CborValue> {
    map.iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
        .ok_or_else(|| MajikSignatureError::validation(format!("{field}.{key} is required"), Some(field)))
}

fn reject_unknown_cbor_fields(map: &[(String, CborValue)], allowed: &[&str], field: &str) -> R<()> {
    if map.iter().any(|(key, _)| !allowed.contains(&key.as_str())) {
        return Err(MajikSignatureError::validation(
            format!("{field} contains unsupported CBOR fields"),
            Some(field),
        ));
    }
    Ok(())
}

fn cbor_text<'a>(value: &'a CborValue, field: &str) -> R<&'a str> {
    match value {
        CborValue::Text(value) => Ok(value),
        _ => Err(MajikSignatureError::validation(format!("{field} must be CBOR text"), Some(field))),
    }
}

fn cbor_bytes(value: &CborValue, field: &str) -> R<Vec<u8>> {
    match value {
        CborValue::Bytes(value) => Ok(value.clone()),
        _ => Err(MajikSignatureError::validation(format!("{field} must be a CBOR byte string"), Some(field))),
    }
}

fn cbor_integer_value(value: &CborValue, field: &str) -> R<i64> {
    match value {
        CborValue::Integer(value) => Ok(*value),
        _ => Err(MajikSignatureError::validation(format!("{field} must be an integer"), Some(field))),
    }
}

fn cbor_optional_text(map: &[(String, CborValue)], key: &str, field: &str) -> R<Option<String>> {
    map.iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| cbor_text(value, &format!("{field}.{key}")).map(str::to_string))
        .transpose()
}

fn hash_from_cbor_value(value: &CborValue, field: &str) -> R<MajikHashJSON> {
    let map = cbor_map(value, field)?;
    reject_unknown_cbor_fields(map, &["alg", "hash"], field)?;
    if map.len() != 2 {
        return Err(MajikSignatureError::validation(
            format!("{field} must contain exactly alg and hash"),
            Some(field),
        ));
    }
    let alg = cbor_text(cbor_field(map, "alg", field)?, &format!("{field}.alg"))?.to_string();
    let hash = cbor_bytes(cbor_field(map, "hash", field)?, &format!("{field}.hash"))?;
    Ok(MajikHash::from_cbor(&MajikHashCBOR { alg, hash })?.to_json())
}

pub(crate) fn timestamp_to_cbor_value(input: &MajikTimestampV3) -> R<CborValue> {
    let token = MajikTimestampV3::from_json(input.clone())?;
    let signature = MajikSignatureRecordV3::from_json((*token.signature).clone())?;
    let signature_value = decode_deterministic_cbor(&signature.to_cbor_bytes()?).map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to decode nested V3 TSA signature", error)
    })?;
    let digest = MajikHash::from_json(&MajikHashJSON {
        alg: token.payload.digest.alg.clone(),
        hash: token.payload.digest.hash.clone(),
    })?;
    let mut payload_fields = vec![
        ("requestId".to_string(), CborValue::Text(token.payload.request_id)),
        (
            "digest".to_string(),
            CborValue::Map(vec![
                ("alg".to_string(), CborValue::Text(digest.to_cbor().alg)),
                ("hash".to_string(), CborValue::Bytes(digest.to_cbor().hash)),
                (
                    "scope".to_string(),
                    CborValue::Text(
                        match token.payload.digest.scope {
                            TSADigestScopeV3::Content => "content",
                            TSADigestScopeV3::Signature => "signature",
                        }
                        .to_string(),
                    ),
                ),
            ]),
        ),
        (
            "nonce".to_string(),
            CborValue::Bytes(B64.decode(&token.payload.nonce).map_err(|error| {
                MajikSignatureError::validation_with_cause(
                    "Invalid TSA nonce Base64",
                    Some("nonce"),
                    MajikSignatureError::with_cause("Base64 decoding failed", error),
                )
            })?),
        ),
        ("timestamp".to_string(), CborValue::Text(token.payload.timestamp)),
    ];
    if let Some(accuracy) = token.payload.accuracy_ms {
        payload_fields.push(("accuracyMs".to_string(), CborValue::Integer(accuracy as i64)));
    }
    let mut tsa_fields = vec![
        ("id".to_string(), CborValue::Text(token.payload.tsa.id)),
        (
            "signerFingerprint".to_string(),
            CborValue::Bytes(B64.decode(&token.payload.tsa.signer_fingerprint).map_err(|error| {
                MajikSignatureError::validation_with_cause(
                    "Invalid TSA signer fingerprint",
                    Some("signerFingerprint"),
                    MajikSignatureError::with_cause("Base64 decoding failed", error),
                )
            })?),
        ),
    ];
    if let Some(policy_id) = token.payload.tsa.policy_id {
        tsa_fields.push(("policyId".to_string(), CborValue::Text(policy_id)));
    }
    payload_fields.push(("tsa".to_string(), CborValue::Map(tsa_fields)));

    let signer_id = B64.decode(&token.policy.signer_id).map_err(|error| {
        MajikSignatureError::validation_with_cause(
            "Invalid TSA policy signer fingerprint",
            Some("policy.signerId"),
            MajikSignatureError::with_cause("Base64 decoding failed", error),
        )
    })?;
    let policy = CborValue::Map(vec![
        ("version".to_string(), CborValue::Integer(3)),
        ("tsaId".to_string(), CborValue::Text(token.policy.tsa_id)),
        ("signerId".to_string(), CborValue::Bytes(signer_id)),
        (
            "algorithms".to_string(),
            CborValue::Array(token.policy.algorithms.into_iter().map(CborValue::Text).collect()),
        ),
    ]);
    Ok(CborValue::Map(vec![
        ("version".to_string(), CborValue::Integer(3)),
        ("payloadVersion".to_string(), CborValue::Integer(3)),
        ("id".to_string(), CborValue::Text(token.id)),
        ("payload".to_string(), CborValue::Map(payload_fields)),
        ("policy".to_string(), policy),
        ("signature".to_string(), signature_value),
    ]))
}

fn timestamp_from_cbor_value(value: &CborValue) -> R<Box<MajikTimestampV3>> {
    let map = cbor_map(value, "tsa")?;
    reject_unknown_cbor_fields(
        map,
        &["version", "payloadVersion", "id", "payload", "policy", "signature"],
        "tsa",
    )?;
    let integer = |map: &[(String, CborValue)], key: &str, field: &str| -> R<i64> {
        match cbor_field(map, key, field)? {
            CborValue::Integer(value) => Ok(*value),
            _ => Err(MajikSignatureError::validation(format!("{field}.{key} must be an integer"), Some(key))),
        }
    };
    if integer(map, "version", "tsa")? != 3 || integer(map, "payloadVersion", "tsa")? != 3 {
        return Err(MajikSignatureError::validation("V3 TSA versions must both be 3", Some("tsa.version")));
    }
    let id = cbor_text(cbor_field(map, "id", "tsa")?, "tsa.id")?.to_string();
    let payload_map = cbor_map(cbor_field(map, "payload", "tsa")?, "tsa.payload")?;
    reject_unknown_cbor_fields(
        payload_map,
        &["requestId", "digest", "nonce", "timestamp", "accuracyMs", "tsa"],
        "tsa.payload",
    )?;
    let digest_map = cbor_map(cbor_field(payload_map, "digest", "tsa.payload")?, "tsa.payload.digest")?;
    reject_unknown_cbor_fields(digest_map, &["alg", "hash", "scope"], "tsa.payload.digest")?;
    let digest = MajikHash::from_cbor(&MajikHashCBOR {
        alg: cbor_text(cbor_field(digest_map, "alg", "tsa.payload.digest")?, "digest.alg")?.to_string(),
        hash: cbor_bytes(cbor_field(digest_map, "hash", "tsa.payload.digest")?, "digest.hash")?,
    })?
    .to_json();
    let scope = match cbor_text(cbor_field(digest_map, "scope", "tsa.payload.digest")?, "digest.scope")? {
        "content" => TSADigestScopeV3::Content,
        "signature" => TSADigestScopeV3::Signature,
        _ => return Err(MajikSignatureError::validation("Unknown TSA digest scope", Some("digest.scope"))),
    };
    let nonce = bytes_to_base64(&cbor_bytes(cbor_field(payload_map, "nonce", "tsa.payload")?, "nonce")?);
    let timestamp = cbor_text(cbor_field(payload_map, "timestamp", "tsa.payload")?, "timestamp")?.to_string();
    let accuracy_ms = payload_map
        .iter()
        .find(|(key, _)| key == "accuracyMs")
        .map(|(_, value)| {
            u64::try_from(cbor_integer_value(value, "accuracyMs")?).map_err(|error| {
                MajikSignatureError::validation_with_cause(
                    "Invalid TSA accuracyMs",
                    Some("accuracyMs"),
                    MajikSignatureError::with_cause("Unsigned conversion failed", error),
                )
            })
        })
        .transpose()?;
    let tsa_map = cbor_map(cbor_field(payload_map, "tsa", "tsa.payload")?, "tsa.payload.tsa")?;
    reject_unknown_cbor_fields(tsa_map, &["id", "signerFingerprint", "policyId"], "tsa.payload.tsa")?;
    let tsa_identity = TSASignerIdentityV3 {
        id: cbor_text(cbor_field(tsa_map, "id", "tsa.payload.tsa")?, "tsa.id")?.to_string(),
        signer_fingerprint: bytes_to_base64(&cbor_bytes(
            cbor_field(tsa_map, "signerFingerprint", "tsa.payload.tsa")?,
            "tsa.signerFingerprint",
        )?),
        policy_id: tsa_map
            .iter()
            .find(|(key, _)| key == "policyId")
            .map(|(_, value)| cbor_text(value, "tsa.policyId").map(str::to_string))
            .transpose()?,
    };
    let payload = MajikTSAPayloadV3 {
        request_id: cbor_text(cbor_field(payload_map, "requestId", "tsa.payload")?, "requestId")?.to_string(),
        digest: TSADigestV3 { alg: digest.alg, hash: digest.hash, scope },
        nonce,
        timestamp,
        accuracy_ms,
        tsa: tsa_identity,
    };

    let policy_map = cbor_map(cbor_field(map, "policy", "tsa")?, "tsa.policy")?;
    reject_unknown_cbor_fields(policy_map, &["version", "tsaId", "signerId", "algorithms"], "tsa.policy")?;
    let version = integer(policy_map, "version", "tsa.policy")?;
    let CborValue::Array(algorithm_values) = cbor_field(policy_map, "algorithms", "tsa.policy")? else {
        return Err(MajikSignatureError::validation(
            "TSA policy algorithms must be an array",
            Some("policy.algorithms"),
        ));
    };
    let mut algorithms = Vec::with_capacity(algorithm_values.len());
    for (index, value) in algorithm_values.iter().enumerate() {
        algorithms.push(cbor_text(value, &format!("policy.algorithms[{index}]"))?.to_string());
    }
    let policy = MajikTimestampPolicyV3 {
        version: u8::try_from(version)
            .map_err(|error| MajikSignatureError::with_cause("Invalid TSA policy version", error))?,
        tsa_id: cbor_text(cbor_field(policy_map, "tsaId", "tsa.policy")?, "policy.tsaId")?.to_string(),
        signer_id: bytes_to_base64(&cbor_bytes(
            cbor_field(policy_map, "signerId", "tsa.policy")?,
            "policy.signerId",
        )?),
        algorithms,
    };
    let signature_value = cbor_field(map, "signature", "tsa")?;
    let signature_bytes = encode_deterministic_cbor(signature_value).map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to encode nested TSA signature CBOR", error)
    })?;
    let signature = MajikSignatureRecordV3::from_cbor_bytes(&signature_bytes)?.to_json();

    Ok(Box::new(MajikTimestampV3::from_json(MajikTimestampV3 {
        version: 3,
        payload_version: 3,
        id,
        payload,
        policy,
        signature: Box::new(signature),
    })?))
}

pub(crate) fn signature_record_to_cbor_value(record: &MajikSignatureV3JSON) -> R<CborValue> {
    validate_record_shape(record)?;
    let signer_id = canonical_signer_fingerprint(&record.signer_id, "signerId")?;
    let mut keys = Vec::with_capacity(record.keys.len());
    for entry in &record.keys {
        let public_key =
            SignatureValidator::validate_public_key(&entry.id, &entry.public_key, "keys.publicKey")?;
        keys.push(CborValue::Map(vec![
            ("id".to_string(), CborValue::Text(entry.id.clone())),
            ("publicKey".to_string(), CborValue::Bytes(public_key)),
        ]));
    }
    let mut signatures = Vec::with_capacity(record.signatures.len());
    for entry in &record.signatures {
        let signature =
            SignatureValidator::validate_signature(&entry.alg, &entry.signature, "signatures.signature")?;
        signatures.push(CborValue::Map(vec![
            ("alg".to_string(), CborValue::Text(entry.alg.clone())),
            ("signature".to_string(), CborValue::Bytes(signature)),
        ]));
    }
    let mut fields = vec![
        ("version".to_string(), CborValue::Integer(3)),
        ("payloadVersion".to_string(), CborValue::Integer(3)),
        ("signerId".to_string(), CborValue::Bytes(signer_id)),
        ("keys".to_string(), CborValue::Array(keys)),
        ("contentHash".to_string(), cbor_hash_value(&record.content_hash, "contentHash")?),
    ];
    if let Some(content_type) = &record.content_type {
        fields.push(("contentType".to_string(), CborValue::Text(content_type.clone())));
    }
    fields.push(("timestamp".to_string(), CborValue::Text(record.timestamp.clone())));
    fields.push(("signatures".to_string(), CborValue::Array(signatures)));
    fields.push(("policyHash".to_string(), cbor_hash_value(&record.policy_hash, "policyHash")?));
    if let Some(valid_until) = &record.valid_until {
        fields.push(("validUntil".to_string(), CborValue::Text(valid_until.clone())));
    }
    if let Some(hash) = &record.version_chain_hash {
        fields.push(("versionChainHash".to_string(), cbor_hash_value(hash, "versionChainHash")?));
    }
    if let Some(hash) = &record.session_context_hash {
        fields.push(("sessionContextHash".to_string(), cbor_hash_value(hash, "sessionContextHash")?));
    }
    if let Some(hash) = &record.previous_signature_hash {
        fields.push(("previousSignatureHash".to_string(), cbor_hash_value(hash, "previousSignatureHash")?));
    }
    if let Some(tsa) = &record.tsa {
        fields.push(("tsa".to_string(), timestamp_to_cbor_value(tsa)?));
    }
    Ok(CborValue::Map(fields))
}

pub(crate) fn signature_record_from_cbor_value(value: &CborValue) -> R<MajikSignatureV3JSON> {
    let map = cbor_map(value, "V3 signature record")?;
    let allowed = [
        "version",
        "payloadVersion",
        "signerId",
        "keys",
        "contentHash",
        "contentType",
        "timestamp",
        "signatures",
        "policyHash",
        "validUntil",
        "versionChainHash",
        "sessionContextHash",
        "previousSignatureHash",
        "tsa",
    ];
    reject_unknown_cbor_fields(map, &allowed, "V3 signature record")?;
    let integer = |key: &str| -> R<i64> {
        match cbor_field(map, key, "V3 signature record")? {
            CborValue::Integer(value) => Ok(*value),
            _ => Err(MajikSignatureError::validation(
                format!("V3 signature record.{key} must be an integer"),
                Some(key),
            )),
        }
    };
    if integer("version")? != 3 || integer("payloadVersion")? != 3 {
        return Err(MajikSignatureError::validation(
            "V3 signature record version and payloadVersion must both be 3",
            Some("version"),
        ));
    }
    let signer_id =
        bytes_to_base64(&cbor_bytes(cbor_field(map, "signerId", "V3 signature record")?, "signerId")?);

    let CborValue::Array(key_values) = cbor_field(map, "keys", "V3 signature record")? else {
        return Err(MajikSignatureError::validation("V3 record keys must be an array", Some("keys")));
    };
    if key_values.is_empty() || key_values.len() > MAX_SIGNATURE_ALGORITHMS_PER_RECORD {
        return Err(MajikSignatureError::validation("V3 record keys exceed configured limits", Some("keys")));
    }
    let mut keys = Vec::with_capacity(key_values.len());
    for (index, value) in key_values.iter().enumerate() {
        let field = format!("keys[{index}]");
        let entry = cbor_map(value, &field)?;
        reject_unknown_cbor_fields(entry, &["id", "publicKey"], &field)?;
        if entry.len() != 2 {
            return Err(MajikSignatureError::validation(
                format!("{field} must contain exactly id and publicKey"),
                Some(&field),
            ));
        }
        let id = cbor_text(cbor_field(entry, "id", &field)?, &format!("{field}.id"))?.to_string();
        let public_key = cbor_bytes(cbor_field(entry, "publicKey", &field)?, &format!("{field}.publicKey"))?;
        keys.push(SignerKeyEntryV3 { id, public_key: bytes_to_base64(&public_key) });
    }

    let CborValue::Array(signature_values) = cbor_field(map, "signatures", "V3 signature record")? else {
        return Err(MajikSignatureError::validation(
            "V3 record signatures must be an array",
            Some("signatures"),
        ));
    };
    if signature_values.is_empty() || signature_values.len() > MAX_SIGNATURE_ALGORITHMS_PER_RECORD {
        return Err(MajikSignatureError::validation(
            "V3 record signatures exceed configured limits",
            Some("signatures"),
        ));
    }
    let mut signatures = Vec::with_capacity(signature_values.len());
    for (index, value) in signature_values.iter().enumerate() {
        let field = format!("signatures[{index}]");
        let entry = cbor_map(value, &field)?;
        reject_unknown_cbor_fields(entry, &["alg", "signature"], &field)?;
        if entry.len() != 2 {
            return Err(MajikSignatureError::validation(
                format!("{field} must contain exactly alg and signature"),
                Some(&field),
            ));
        }
        let alg = cbor_text(cbor_field(entry, "alg", &field)?, &format!("{field}.alg"))?.to_string();
        let signature = cbor_bytes(cbor_field(entry, "signature", &field)?, &format!("{field}.signature"))?;
        signatures.push(SignatureEntryV3 { alg, signature: bytes_to_base64(&signature) });
    }

    Ok(MajikSignatureV3JSON {
        version: 3,
        payload_version: 3,
        signer_id,
        keys,
        content_hash: hash_from_cbor_value(
            cbor_field(map, "contentHash", "V3 signature record")?,
            "contentHash",
        )?,
        content_type: cbor_optional_text(map, "contentType", "V3 signature record")?,
        timestamp: cbor_text(cbor_field(map, "timestamp", "V3 signature record")?, "timestamp")?.to_string(),
        signatures,
        policy_hash: hash_from_cbor_value(
            cbor_field(map, "policyHash", "V3 signature record")?,
            "policyHash",
        )?,
        valid_until: cbor_optional_text(map, "validUntil", "V3 signature record")?,
        version_chain_hash: map
            .iter()
            .find(|(key, _)| key == "versionChainHash")
            .map(|(_, value)| hash_from_cbor_value(value, "versionChainHash"))
            .transpose()?,
        session_context_hash: map
            .iter()
            .find(|(key, _)| key == "sessionContextHash")
            .map(|(_, value)| hash_from_cbor_value(value, "sessionContextHash"))
            .transpose()?,
        previous_signature_hash: map
            .iter()
            .find(|(key, _)| key == "previousSignatureHash")
            .map(|(_, value)| hash_from_cbor_value(value, "previousSignatureHash"))
            .transpose()?,
        tsa: map
            .iter()
            .find(|(key, _)| key == "tsa")
            .map(|(_, value)| timestamp_from_cbor_value(value))
            .transpose()?,
    })
}

fn validate_record_shape(record: &MajikSignatureV3JSON) -> R<()> {
    if record.version != 3 {
        return Err(MajikSignatureError::validation(
            "V3 signature record version must be 3",
            Some("version"),
        ));
    }
    if record.payload_version != 3 {
        return Err(MajikSignatureError::validation("V3 payloadVersion must be 3", Some("payloadVersion")));
    }
    if record.signer_id.is_empty() || record.signer_id.len() > MAX_SIGNER_ID_CHARS {
        return Err(MajikSignatureError::validation(
            "signerId must be a non-empty bounded string",
            Some("signerId"),
        ));
    }
    canonical_signer_fingerprint(&record.signer_id, "signerId")?;
    CoreSignatureValidator::validate_timestamp_for_signing(&record.timestamp)?;
    CoreSignatureValidator::validate_content_type(record.content_type.as_deref())?;
    CoreSignatureValidator::validate_valid_until(record.valid_until.as_deref())?;
    HashValidator::parse_json(&record.content_hash)?;
    HashValidator::parse_json(&record.policy_hash)?;

    if record.keys.is_empty()
        || record.keys.len() > MAX_SIGNATURE_ALGORITHMS_PER_RECORD
        || record.signatures.len() != record.keys.len()
    {
        return Err(MajikSignatureError::validation(
            "V3 keys and signatures must contain the same non-empty bounded algorithm set",
            Some("signatures"),
        ));
    }

    let key_ids = record.keys.iter().map(|entry| entry.id.clone()).collect::<Vec<_>>();
    let algorithm_ids = SignatureHandlerRegistry::resolve(&key_ids)?;
    if algorithm_ids != key_ids {
        return Err(MajikSignatureError::validation(
            "V3 keys must be sorted by algorithm ID and contain no duplicates",
            Some("keys"),
        ));
    }
    let signature_ids = record.signatures.iter().map(|entry| entry.alg.clone()).collect::<Vec<_>>();
    let normalized_signature_ids = SignatureHandlerRegistry::resolve(&signature_ids)?;
    if algorithm_ids != normalized_signature_ids {
        return Err(MajikSignatureError::validation(
            "V3 keys and signatures must declare the same unique algorithm set",
            Some("signatures"),
        ));
    }

    for entry in &record.keys {
        SignatureValidator::validate_public_key(&entry.id, &entry.public_key, "keys.publicKey")?;
    }
    for entry in &record.signatures {
        SignatureValidator::validate_signature(&entry.alg, &entry.signature, "signatures.signature")?;
    }

    if let Some(tsa) = &record.tsa {
        MajikTimestampV3::from_json((**tsa).clone())?;
    }

    for (field, value) in [
        ("versionChainHash", record.version_chain_hash.as_ref()),
        ("sessionContextHash", record.session_context_hash.as_ref()),
        ("previousSignatureHash", record.previous_signature_hash.as_ref()),
    ] {
        if let Some(value) = value {
            HashValidator::parse_json(value).map_err(|error| {
                MajikSignatureError::validation_with_cause(
                    format!("{field} must be a valid algorithm-tagged digest"),
                    Some(field),
                    error,
                )
            })?;
        }
    }
    Ok(())
}

impl crate::core::implementations::VersionedSignatureRecordContract for MajikSignatureRecordV3 {
    fn protocol_version(&self) -> crate::core::implementations::ProtocolVersion {
        crate::core::implementations::ProtocolVersion::V3
    }

    fn signer_id(&self) -> &str {
        self.signer_id()
    }

    fn algorithms(&self) -> Vec<String> {
        self.algorithms()
    }
}
