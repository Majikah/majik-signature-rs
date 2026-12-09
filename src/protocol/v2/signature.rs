use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use jiff::Timestamp;
use majik_key::{KeyId, MajikKey};
use zeroize::Zeroizing;

use crate::core::constants::{
    MAX_SIGNATURE_ALGORITHMS_PER_RECORD, MAX_SIGNER_ID_CHARS, MAX_TSA_FIELD_CHARS,
    MAX_TSA_SIGNATURE_NESTING,
};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{bytes_to_base64, HashValidator, MajikHash};
use crate::core::payload::{
    build_signature_attestation_bytes_v2, build_signing_payload_v2, build_tsa_canonical_bytes_v2,
    PayloadFieldsV2,
};
use crate::core::signature::{MajikSignatureHandler, SignatureHandlerRegistry, SignatureValidator};
use crate::core::time::now_iso;
use crate::core::validator::CoreSignatureValidator;
use crate::protocol::v1::types::TsaDigestScope;
use crate::protocol::v2::types::{
    ExpectedSignerV2, MajikSignatureV2JSON, MajikTimestampV2, MajikTsaPayloadV2, MajikTsaRequestV2,
    SignOptionsV2, SignTsaOptionsV2, SignatureEntry, SignerKeyEntry, TsaDigestV2, TsaIdentityV2,
    TsaVerificationResultV2, VerificationResultV2,
};

type R<T> = MajikSignatureResult<T>;

fn resolve_key_id(algorithm: &str) -> R<KeyId> {
    SignatureHandlerRegistry::require(algorithm)?;
    KeyId::parse(algorithm).ok_or_else(|| {
        MajikSignatureError::validation(
            format!("No Majik Key identifier is registered for {algorithm}"),
            Some("alg"),
        )
    })
}

/// Build canonical V2 payload bytes through the shared core payload module.
fn build_record_signing_payload_v2(record: &MajikSignatureV2JSON) -> Vec<u8> {
    let algorithms = record.keys.iter().map(|entry| entry.id.clone()).collect::<Vec<_>>();
    build_signing_payload_v2(&PayloadFieldsV2 {
        signer_id: &record.signer_id,
        algorithms: &algorithms,
        keys: &record.keys,
        timestamp: &record.timestamp,
        content_type: record.content_type.as_deref(),
        content_hash: &record.content_hash,
        allowlist_hash: record.allowlist_hash.as_ref(),
        policy_hash: record.policy_hash.as_ref(),
        valid_until: record.valid_until.as_deref(),
        version_chain_hash: record.version_chain_hash.as_ref(),
        session_context_hash: record.session_context_hash.as_ref(),
    })
}

/// Immutable V2 signature record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikSignatureRecordV2 {
    data: MajikSignatureV2JSON,
}

impl MajikSignatureRecordV2 {
    /// Sign content using the selected V2 signature handler set.
    ///
    /// The default profile is Ed25519 + ML-DSA-87. Private key material is
    /// obtained from the unlocked MajikKey and held in zeroizing buffers.
    pub fn sign(content: &[u8], key: &MajikKey, options: Option<&SignOptionsV2>) -> R<Self> {
        if key.is_locked() {
            return Err(MajikSignatureError::key("MajikKey is locked. Call unlock() before signing."));
        }
        let defaults = SignOptionsV2::default();
        let options = options.unwrap_or(&defaults);
        let algorithms = options.algorithms.clone().unwrap_or_else(|| {
            crate::core::signature::DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| id.to_string()).collect()
        });
        let algorithms = SignatureHandlerRegistry::resolve(&algorithms)?;

        let hash_algorithm = options.hash_algorithm.unwrap_or_default();
        let content_hash = MajikHash::digest(content, hash_algorithm).to_json();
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

        let mut keys = Vec::with_capacity(algorithms.len());
        for algorithm in &algorithms {
            let key_id = resolve_key_id(algorithm)?;
            let public_key = key.get_public_key(key_id).map_err(|error| {
                MajikSignatureError::key_with_cause(
                    format!("Failed to read public key for {algorithm}"),
                    error,
                )
            })?;
            let info = SignatureHandlerRegistry::require(algorithm)?;
            if public_key.len() != info.public_key_bytes {
                return Err(MajikSignatureError::key(format!(
                    "Public key for {algorithm} must contain exactly {} bytes",
                    info.public_key_bytes
                )));
            }
            keys.push(SignerKeyEntry { id: algorithm.clone(), public_key: bytes_to_base64(&public_key) });
        }
        keys.sort_by(|left, right| left.id.cmp(&right.id));

        let mut unsigned = MajikSignatureV2JSON {
            version: 2,
            payload_version: 2,
            signer_id,
            keys,
            content_hash,
            content_type: options.content_type.clone(),
            timestamp,
            signatures: Vec::new(),
            allowlist_hash: options.allowlist_hash.as_ref().map(MajikHash::to_json),
            valid_until: options.valid_until.clone(),
            version_chain_hash: options.version_chain_hash.as_ref().map(MajikHash::to_json),
            session_context_hash: options.session_context_hash.as_ref().map(MajikHash::to_json),
            policy_hash: options.policy_hash.as_ref().map(MajikHash::to_json),
            tsa: None,
        };

        let payload = build_record_signing_payload_v2(&unsigned);
        let mut signatures = Vec::with_capacity(algorithms.len());
        for algorithm in &algorithms {
            let key_id = resolve_key_id(algorithm)?;
            // get_private_key returns an owned Vec; wipe the temporary buffer
            // even when validation or signing exits early.
            let private_key = Zeroizing::new(key.get_private_key(key_id).map_err(|error| {
                MajikSignatureError::key_with_cause(
                    format!("Failed to read private key for {algorithm}"),
                    error,
                )
            })?);
            let signature = MajikSignatureHandler::sign(algorithm, &payload, &private_key[..])?;
            let info = SignatureHandlerRegistry::get(algorithm).expect("resolved handler exists");
            if signature.len() != info.signature_bytes {
                return Err(MajikSignatureError::new(format!(
                    "SignatureHandler {algorithm} returned an invalid signature length"
                )));
            }
            signatures.push(SignatureEntry { alg: algorithm.clone(), signature: B64.encode(signature) });
        }
        signatures.sort_by(|left, right| left.alg.cmp(&right.alg));
        unsigned.signatures = signatures;
        Ok(Self { data: unsigned })
    }

    /// Strictly parse a V2 JSON record. Parsing validates structure, not signer trust.
    pub fn from_json(input: MajikSignatureV2JSON) -> R<Self> {
        validate_record_shape(&input)?;
        Ok(Self { data: input })
    }

    /// Return a detached JSON snapshot.
    pub fn to_json(&self) -> MajikSignatureV2JSON {
        self.data.clone()
    }

    /// Return the signer fingerprint.
    pub fn signer_id(&self) -> &str {
        &self.data.signer_id
    }

    /// Return the algorithm-tagged content hash.
    pub fn content_hash(&self) -> R<MajikHash> {
        MajikHash::from_json(&self.data.content_hash)
    }

    /// Return the sorted algorithms represented in this record.
    pub fn algorithms(&self) -> Vec<String> {
        self.data.signatures.iter().map(|entry| entry.alg.clone()).collect()
    }

    /// Build an algorithm-tagged V2 TSA request. Content scope reuses the
    /// record digest; signature scope commits to the canonical unsigned record.
    pub fn build_tsa_request_payload(
        &self,
        scope: Option<TsaDigestScope>,
        signature_digest_algorithm: Option<crate::core::hash::HashAlgorithmId>,
    ) -> R<MajikTsaRequestV2> {
        let scope = scope.unwrap_or(TsaDigestScope::Content);
        let hash = match scope {
            TsaDigestScope::Content => self.content_hash()?,
            TsaDigestScope::Signature => MajikHash::digest(
                &build_signature_attestation_bytes_v2(&self.data),
                signature_digest_algorithm.unwrap_or_default(),
            ),
        };
        Ok(MajikTsaRequestV2 {
            digest: TsaDigestV2 { hash: hash.to_json(), scope: Some(scope) },
        })
    }

    /// Issue a V2 TSA token using an independently controlled Majik Key.
    pub fn sign_tsa(
        request: &MajikTsaRequestV2,
        key: &MajikKey,
        tsa: TsaIdentityV2,
        options: Option<&SignTsaOptionsV2>,
    ) -> R<MajikTimestampV2> {
        if key.is_locked() {
            return Err(MajikSignatureError::key("MajikKey is locked. Unlock it before TSA signing."));
        }
        if tsa.id.trim().is_empty()
            || tsa.id.chars().count() > MAX_TSA_FIELD_CHARS
            || tsa.signer_fingerprint != key.fingerprint()
        {
            return Err(MajikSignatureError::validation(
                "TSA identity must include a bounded id and match the TSA signing key fingerprint",
                Some("tsa"),
            ));
        }
        let digest = MajikHash::from_json(&request.digest.hash)?;
        let defaults = SignTsaOptionsV2::default();
        let options = options.unwrap_or(&defaults);

        let nonce = if let Some(nonce) = options.nonce.as_deref() {
            nonce.to_string()
        } else {
            let mut bytes = [0u8; 32];
            getrandom::fill(&mut bytes).map_err(|error| {
                MajikSignatureError::new(format!("Failed to gather randomness for TSA nonce: {error}"))
            })?;
            bytes_to_base64(&bytes)
        };
        let decoded_nonce = B64.decode(&nonce).map_err(|_| {
            MajikSignatureError::validation("TSA nonce must be canonical Base64", Some("nonce"))
        })?;
        if decoded_nonce.len() != 32 || B64.encode(&decoded_nonce) != nonce {
            return Err(MajikSignatureError::validation(
                "TSA nonce must encode exactly 32 bytes using canonical Base64",
                Some("nonce"),
            ));
        }

        let timestamp = options.timestamp.clone().unwrap_or_else(now_iso);
        CoreSignatureValidator::validate_timestamp_for_signing(&timestamp)?;
        let id = options.id.clone().unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        if id.trim().is_empty() || id.chars().count() > MAX_TSA_FIELD_CHARS {
            return Err(MajikSignatureError::validation(
                "TSA token id must be a non-empty bounded string",
                Some("id"),
            ));
        }

        let payload = MajikTsaPayloadV2 { digest: request.digest.clone(), nonce, timestamp: timestamp.clone(), tsa };
        let canonical = build_tsa_canonical_bytes_v2(&payload);
        let sign_options = SignOptionsV2 {
            algorithms: options.algorithms.clone(),
            hash_algorithm: options.hash_algorithm,
            timestamp: Some(timestamp),
            ..SignOptionsV2::default()
        };
        let signature = Self::sign(&canonical, key, Some(&sign_options))?;
        Ok(MajikTimestampV2 {
            version: 2,
            payload_version: 2,
            id,
            payload,
            signature: Box::new(signature.to_json()),
        })
    }

    /// Return a new immutable record with a verified V2 TSA token attached.
    /// Existing timestamp tokens cannot be replaced.
    pub fn with_tsa(
        &self,
        timestamp: MajikTimestampV2,
        trusted_tsa_signer: Option<&ExpectedSignerV2>,
    ) -> R<Self> {
        if self.data.tsa.is_some() {
            return Err(MajikSignatureError::validation(
                "A TSA token is already attached to this signature",
                Some("tsa"),
            ));
        }
        let mut data = self.data.clone();
        data.tsa = Some(Box::new(timestamp));
        let candidate = Self::from_json(data)?;
        let verification = candidate.verify_tsa(trusted_tsa_signer)?;
        if !verification.valid {
            return Err(MajikSignatureError::verification(format!(
                "TSA token validation failed: {}",
                verification.reason.as_deref().unwrap_or("unknown error")
            )));
        }
        Ok(candidate)
    }

    /// Verify the attached TSA digest, canonical payload and signature.
    /// Without a separately trusted signer, validity means self-consistency only.
    pub fn verify_tsa(
        &self,
        trusted_tsa_signer: Option<&ExpectedSignerV2>,
    ) -> R<TsaVerificationResultV2> {
        let Some(timestamp) = self.data.tsa.as_deref() else {
            return Ok(TsaVerificationResultV2 {
                valid: false,
                trusted: false,
                reason: Some("No TSA token is attached".into()),
                ..TsaVerificationResultV2::default()
            });
        };
        let base = |reason: Option<String>| TsaVerificationResultV2 {
            valid: false,
            trusted: false,
            tsa_id: Some(timestamp.payload.tsa.id.clone()),
            signer_id: Some(timestamp.signature.signer_id.clone()),
            timestamp: Some(timestamp.payload.timestamp.clone()),
            digest: Some(timestamp.payload.digest.clone()),
            reason,
        };
        if timestamp.payload.tsa.signer_fingerprint != timestamp.signature.signer_id {
            return Ok(base(Some(
                "TSA identity fingerprint does not match the embedded TSA signer".into(),
            )));
        }

        let declared_digest = MajikHash::from_json(&timestamp.payload.digest.hash)?;
        let expected_digest = match timestamp.payload.digest.scope.unwrap_or(TsaDigestScope::Content) {
            TsaDigestScope::Content => self.content_hash()?,
            TsaDigestScope::Signature => MajikHash::digest(
                &build_signature_attestation_bytes_v2(&self.data),
                declared_digest.alg(),
            ),
        };
        if !expected_digest.equals(&declared_digest) {
            let reason = if timestamp.payload.digest.scope == Some(TsaDigestScope::Signature) {
                "TSA digest does not match the canonical V2 signature attestation"
            } else {
                "TSA digest does not match the signed content hash"
            };
            return Ok(base(Some(reason.into())));
        }

        let canonical = build_tsa_canonical_bytes_v2(&timestamp.payload);
        let token_record = Self::from_json((*timestamp.signature).clone())?;
        let embedded_signer = ExpectedSignerV2 {
            signer_id: timestamp.signature.signer_id.clone(),
            keys: timestamp.signature.keys.clone(),
        };
        let expected_signer = trusted_tsa_signer.unwrap_or(&embedded_signer);
        if expected_signer.signer_id != timestamp.payload.tsa.signer_fingerprint {
            return Ok(base(Some(
                "TSA identity does not match the trusted TSA signer fingerprint".into(),
            )));
        }
        let verification = token_record.verify(&canonical, expected_signer, None)?;
        Ok(TsaVerificationResultV2 {
            valid: verification.valid,
            trusted: trusted_tsa_signer.is_some() && verification.valid,
            tsa_id: Some(timestamp.payload.tsa.id.clone()),
            signer_id: Some(timestamp.signature.signer_id.clone()),
            timestamp: Some(timestamp.payload.timestamp.clone()),
            digest: Some(timestamp.payload.digest.clone()),
            reason: verification.reason,
        })
    }

    /// Re-run structural validation without verifying cryptographic signatures.
    pub fn validate(&self) -> R<()> {
        validate_record_shape(&self.data)
    }

    /// Verify content and every signature using a separately supplied trusted signer.
    pub fn verify(
        &self,
        content: &[u8],
        expected_signer: &ExpectedSignerV2,
        now: Option<Timestamp>,
    ) -> R<VerificationResultV2> {
        let invalid = |reason: Option<String>, expired: Option<bool>| VerificationResultV2 {
            valid: false,
            signer_id: Some(self.data.signer_id.clone()),
            content_hash: Some(self.data.content_hash.clone()),
            algorithms: Some(self.algorithms()),
            timestamp: self.data.timestamp.clone(),
            content_type: self.data.content_type.clone(),
            expired,
            reason,
        };

        validate_record_shape(&self.data)?;
        if self.data.payload_version != 2 {
            return Ok(invalid(
                Some("This V2 Rust verifier currently verifies payloadVersion 2 records only".into()),
                None,
            ));
        }
        if expected_signer.signer_id != self.data.signer_id {
            return Ok(invalid(
                Some("Trusted signer fingerprint does not match signature signerId".into()),
                None,
            ));
        }

        let mut expected_keys = expected_signer.keys.clone();
        expected_keys.sort_by(|left, right| left.id.cmp(&right.id));
        let mut embedded_keys = self.data.keys.clone();
        embedded_keys.sort_by(|left, right| left.id.cmp(&right.id));
        if expected_keys != embedded_keys {
            return Ok(invalid(
                Some("Supplied trusted public keys do not exactly match the V2 signer key set".into()),
                None,
            ));
        }

        let hash = MajikHash::from_json(&self.data.content_hash)?;
        let computed = MajikHash::digest(content, hash.alg());
        if !hash.equals(&computed) {
            return Ok(invalid(Some("Content digest does not match the signed contentHash".into()), None));
        }

        let payload = build_record_signing_payload_v2(&self.data);
        for signature_entry in &self.data.signatures {
            let info = SignatureHandlerRegistry::require(&signature_entry.alg)?;
            let key_entry =
                expected_keys.iter().find(|entry| entry.id == signature_entry.alg).ok_or_else(|| {
                    MajikSignatureError::validation(
                        format!("Trusted signer has no public key for {}", signature_entry.alg),
                        Some("keys"),
                    )
                })?;
            let public_key = SignatureValidator::validate_public_key(
                &signature_entry.alg,
                &key_entry.public_key,
                "keys.publicKey",
            )?;
            let signature = SignatureValidator::validate_signature(
                &signature_entry.alg,
                &signature_entry.signature,
                "signatures.signature",
            )?;
            if !MajikSignatureHandler::verify(&signature_entry.alg, &payload, &signature, &public_key)? {
                return Ok(invalid(Some(format!("Invalid {} signature", info.name)), None));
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
                return Ok(invalid(Some(format!("Signature expired at {valid_until}")), Some(true)));
            }
        }

        Ok(VerificationResultV2 {
            valid: true,
            signer_id: Some(self.data.signer_id.clone()),
            content_hash: Some(self.data.content_hash.clone()),
            algorithms: Some(self.algorithms()),
            timestamp: self.data.timestamp.clone(),
            content_type: self.data.content_type.clone(),
            expired: Some(false),
            reason: None,
        })
    }
}

fn validate_record_shape(record: &MajikSignatureV2JSON) -> R<()> {
    validate_record_shape_at_depth(record, 0)
}

fn validate_record_shape_at_depth(record: &MajikSignatureV2JSON, depth: usize) -> R<()> {
    if record.version != 2 {
        return Err(MajikSignatureError::validation(
            "V2 signature record version must be 2",
            Some("version"),
        ));
    }
    if record.payload_version != 1 && record.payload_version != 2 {
        return Err(MajikSignatureError::validation("payloadVersion must be 1 or 2", Some("payloadVersion")));
    }
    if record.signer_id.is_empty() || record.signer_id.len() > MAX_SIGNER_ID_CHARS {
        return Err(MajikSignatureError::validation(
            "signerId must be a non-empty bounded string",
            Some("signerId"),
        ));
    }
    CoreSignatureValidator::validate_timestamp_for_signing(&record.timestamp)?;
    CoreSignatureValidator::validate_content_type(record.content_type.as_deref())?;
    CoreSignatureValidator::validate_valid_until(record.valid_until.as_deref())?;
    HashValidator::parse_json(&record.content_hash)?;
    if record.keys.is_empty() || record.keys.len() > MAX_SIGNATURE_ALGORITHMS_PER_RECORD {
        return Err(MajikSignatureError::validation(
            "keys must contain a non-empty bounded algorithm set",
            Some("keys"),
        ));
    }
    if record.signatures.is_empty()
        || record.signatures.len() > MAX_SIGNATURE_ALGORITHMS_PER_RECORD
        || record.signatures.len() != record.keys.len()
    {
        return Err(MajikSignatureError::validation(
            "signatures must contain exactly one entry per key algorithm",
            Some("signatures"),
        ));
    }

    let key_ids = record.keys.iter().map(|entry| entry.id.clone()).collect::<Vec<_>>();
    let algorithm_ids = SignatureHandlerRegistry::resolve(&key_ids)?;
    let signature_ids = record.signatures.iter().map(|entry| entry.alg.clone()).collect::<Vec<_>>();
    let normalized_signature_ids = SignatureHandlerRegistry::resolve(&signature_ids)?;
    if algorithm_ids != normalized_signature_ids {
        return Err(MajikSignatureError::validation(
            "keys and signatures must declare the same unique algorithm set",
            Some("signatures"),
        ));
    }

    let mut previous: Option<&str> = None;
    for entry in &record.keys {
        if previous.is_some_and(|value| value >= entry.id.as_str()) {
            return Err(MajikSignatureError::validation(
                "keys must be sorted by algorithm ID and must not contain duplicates",
                Some("keys"),
            ));
        }
        previous = Some(&entry.id);
        SignatureValidator::validate_public_key(&entry.id, &entry.public_key, "keys.publicKey")?;
    }
    let mut previous_signature: Option<&str> = None;
    for entry in &record.signatures {
        if previous_signature.is_some_and(|value| value >= entry.alg.as_str()) {
            return Err(MajikSignatureError::validation(
                "signatures must be sorted by algorithm ID and must not contain duplicates",
                Some("signatures"),
            ));
        }
        previous_signature = Some(&entry.alg);
        SignatureValidator::validate_signature(&entry.alg, &entry.signature, "signatures.signature")?;
    }

    if let Some(value) = record.allowlist_hash.as_ref() {
        HashValidator::parse_json(value)?;
    }
    if let Some(value) = record.version_chain_hash.as_ref() {
        HashValidator::parse_json(value)?;
    }
    if let Some(value) = record.session_context_hash.as_ref() {
        MajikHash::from_json(value)?;
    }
    if let Some(value) = record.policy_hash.as_ref() {
        MajikHash::from_json(value)?;
    }
    if let Some(timestamp) = record.tsa.as_deref() {
        if depth >= MAX_TSA_SIGNATURE_NESTING {
            return Err(MajikSignatureError::validation(
                "Nested TSA signature depth exceeds the configured limit",
                Some("tsa"),
            ));
        }
        validate_timestamp_v2(timestamp, depth + 1)?;
    }
    Ok(())
}

fn validate_timestamp_v2(timestamp: &MajikTimestampV2, depth: usize) -> R<()> {
    if timestamp.version != 2 || timestamp.payload_version != 2 {
        return Err(MajikSignatureError::validation(
            "V2 TSA token and payload versions must both be 2",
            Some("tsa.version"),
        ));
    }
    if timestamp.id.trim().is_empty()
        || timestamp.id.chars().count() > MAX_TSA_FIELD_CHARS
        || timestamp.payload.tsa.id.trim().is_empty()
        || timestamp.payload.tsa.id.chars().count() > MAX_TSA_FIELD_CHARS
        || timestamp.payload.tsa.signer_fingerprint.trim().is_empty()
        || timestamp.payload.tsa.signer_fingerprint.chars().count() > MAX_SIGNER_ID_CHARS
    {
        return Err(MajikSignatureError::validation(
            "TSA token id and identity fields must be non-empty bounded strings",
            Some("tsa"),
        ));
    }
    CoreSignatureValidator::validate_timestamp_for_signing(&timestamp.payload.timestamp)?;
    let nonce = B64.decode(&timestamp.payload.nonce).map_err(|_| {
        MajikSignatureError::validation("TSA nonce must be canonical Base64", Some("tsa.payload.nonce"))
    })?;
    if nonce.len() != 32 || B64.encode(&nonce) != timestamp.payload.nonce {
        return Err(MajikSignatureError::validation(
            "TSA nonce must encode exactly 32 bytes using canonical Base64",
            Some("tsa.payload.nonce"),
        ));
    }
    MajikHash::from_json(&timestamp.payload.digest.hash)?;
    validate_record_shape_at_depth(&timestamp.signature, depth)
}
