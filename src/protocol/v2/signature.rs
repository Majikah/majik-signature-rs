//! Crypto-agile V2 signature records and their canonical signing payload.
//!
//! The V2 wire model is algorithm-tagged and defaults to the same hybrid
//! Ed25519 + ML-DSA-87 profile as the current TypeScript SDK. The Rust handler
//! registry is intentionally limited to primitives implemented and validated
//! by this crate; unsupported IDs fail closed instead of being silently
//! substituted or accepted based on key length alone.

use std::collections::BTreeSet;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey, VerifyingKey};
use fips204::ml_dsa_87;
use fips204::traits::{SerDes as _, Signer as _, Verifier as _};
use jiff::Timestamp;
use serde::Serialize;
use zeroize::Zeroizing;

use majik_key::{KeyId, MajikKey};

use crate::core::constants::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SECRET_KEY_LEN, ED25519_SIGNATURE_LEN,
    MAX_CONTENT_TYPE_CHARS, MAX_SIGNATURE_ALGORITHMS_PER_RECORD,
    MAX_SIGNER_ID_CHARS, MAX_TIMESTAMP_CHARS, ML_DSA_87_PUBLIC_KEY_LEN,
    ML_DSA_87_SECRET_KEY_LEN, ML_DSA_87_SIGNATURE_LEN,
};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::bytes_to_base64;
use crate::core::hash_agility::{HashAlgorithmId, MajikHash};
use crate::core::time::now_iso;
use crate::protocol::v2::types::{
    ExpectedSignerV2, MajikSignatureV2JSON, SignOptionsV2, SignatureEntry,
    SignerKeyEntry, VerificationResultV2,
};

type R<T> = MajikSignatureResult<T>;

/// Default V2 signing profile: classical Ed25519 plus post-quantum ML-DSA-87.
pub const DEFAULT_SIGNATURE_ALGORITHMS: [&str; 2] = [
    "classic:ed25519",
    "pq:ml-dsa-87",
];

/// Metadata for one signature algorithm implemented by this Rust build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureAlgorithmInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub standard: &'static str,
    pub public_key_bytes: usize,
    pub private_key_bytes: usize,
    pub signature_bytes: usize,
}

/// Immutable handler registry. This initial Rust registry exposes the two
/// algorithms required by the default hybrid profile; other Majik Key
/// signature IDs remain rejected until their Rust primitives are integrated.
pub struct SignatureHandlerRegistry;

const SIGNATURE_ALGORITHMS: [SignatureAlgorithmInfo; 2] = [
    SignatureAlgorithmInfo {
        id: "classic:ed25519",
        name: "Ed25519",
        standard: "RFC 8032",
        public_key_bytes: ED25519_PUBLIC_KEY_LEN,
        private_key_bytes: ED25519_SECRET_KEY_LEN,
        signature_bytes: ED25519_SIGNATURE_LEN,
    },
    SignatureAlgorithmInfo {
        id: "pq:ml-dsa-87",
        name: "ML-DSA-87",
        standard: "FIPS 204",
        public_key_bytes: ML_DSA_87_PUBLIC_KEY_LEN,
        private_key_bytes: ML_DSA_87_SECRET_KEY_LEN,
        signature_bytes: ML_DSA_87_SIGNATURE_LEN,
    },
];

impl SignatureHandlerRegistry {
    /// List the concrete handlers compiled into this Rust crate.
    pub fn list() -> &'static [SignatureAlgorithmInfo] {
        &SIGNATURE_ALGORITHMS
    }

    /// Resolve a handler by its permanent Majik Key ID.
    pub fn get(id: &str) -> Option<&'static SignatureAlgorithmInfo> {
        SIGNATURE_ALGORITHMS.iter().find(|entry| entry.id == id)
    }

    /// Validate and sort a non-empty, duplicate-free algorithm selection.
    pub fn resolve(ids: &[String]) -> R<Vec<String>> {
        if ids.is_empty() {
            return Err(MajikSignatureError::validation(
                "At least one signature algorithm must be selected",
                Some("algorithms"),
            ));
        }
        if ids.len() > MAX_SIGNATURE_ALGORITHMS_PER_RECORD {
            return Err(MajikSignatureError::validation(
                format!(
                    "At most {} signature algorithms may be selected",
                    MAX_SIGNATURE_ALGORITHMS_PER_RECORD
                ),
                Some("algorithms"),
            ));
        }
        let mut unique = BTreeSet::new();
        for id in ids {
            if id.is_empty() || id.len() > 128 || !unique.insert(id.as_str()) {
                return Err(MajikSignatureError::validation(
                    format!("Signature algorithm IDs must be non-empty and unique: {id}"),
                    Some("algorithms"),
                ));
            }
            if Self::get(id).is_none() {
                return Err(MajikSignatureError::validation(
                    format!("No SignatureHandler is registered for {id}"),
                    Some("algorithms"),
                ));
            }
        }
        Ok(unique.into_iter().map(str::to_string).collect())
    }
}

#[derive(Serialize)]
struct CanonicalPayloadV2<'a> {
    v: u8,
    id: &'a str,
    alg: &'a [String],
    keys: &'a [SignerKeyEntry],
    ts: &'a str,
    ct: Option<&'a str>,
    hash: &'a crate::core::hash_agility::MajikHashJSON,
    #[serde(skip_serializing_if = "Option::is_none")]
    alh: Option<&'a crate::core::hash_agility::MajikHashJSON>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ph: Option<&'a crate::core::hash_agility::MajikHashJSON>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vu: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vch: Option<&'a crate::core::hash_agility::MajikHashJSON>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sch: Option<&'a crate::core::hash_agility::MajikHashJSON>,
}

/// Build the exact domain-separated V2 payload. Algorithm and key arrays must
/// already be sorted by code point; this function sorts detached copies.
pub fn build_signing_payload_v2(record: &MajikSignatureV2JSON) -> R<Vec<u8>> {
    let mut algorithms = record.keys.iter().map(|entry| entry.id.clone()).collect::<Vec<_>>();
    algorithms.sort();
    let mut keys = record.keys.clone();
    keys.sort_by(|left, right| left.id.cmp(&right.id));

    let payload = CanonicalPayloadV2 {
        v: 2,
        id: &record.signer_id,
        alg: &algorithms,
        keys: &keys,
        ts: &record.timestamp,
        ct: record.content_type.as_deref(),
        hash: &record.content_hash,
        alh: record.allowlist_hash.as_ref(),
        ph: record.policy_hash.as_ref(),
        vu: record.valid_until.as_deref(),
        vch: record.version_chain_hash.as_ref(),
        sch: record.session_context_hash.as_ref(),
    };
    let json = serde_json::to_vec(&payload).map_err(|error| {
        MajikSignatureError::with_cause("Failed to serialize canonical V2 signing payload", error)
    })?;
    let mut result = b"majik-signature-v2:".to_vec();
    result.extend_from_slice(&json);
    Ok(result)
}

fn decode_canonical_base64(value: &str, field: &str, expected_bytes: usize) -> R<Vec<u8>> {
    let expected_chars = expected_bytes.div_ceil(3) * 4;
    if value.len() != expected_chars {
        return Err(MajikSignatureError::validation(
            format!("{field} must be canonical Base64 for exactly {expected_bytes} bytes"),
            Some(field),
        ));
    }
    let decoded = B64.decode(value).map_err(|error| {
        MajikSignatureError::with_cause(
            format!("{field} must be canonical Base64"),
            error,
        )
    })?;
    if decoded.len() != expected_bytes || B64.encode(&decoded) != value {
        return Err(MajikSignatureError::validation(
            format!("{field} must be canonical Base64 for exactly {expected_bytes} bytes"),
            Some(field),
        ));
    }
    Ok(decoded)
}

fn resolve_key_id(algorithm: &str) -> R<KeyId> {
    match algorithm {
        "classic:ed25519" => Ok(KeyId::Ed25519),
        "pq:ml-dsa-87" => Ok(KeyId::MlDsa87),
        _ => Err(MajikSignatureError::validation(
            format!("No Rust signature adapter is registered for {algorithm}"),
            Some("alg"),
        )),
    }
}

fn sign_with_handler(algorithm: &str, message: &[u8], private_key: &[u8]) -> R<Vec<u8>> {
    let info = SignatureHandlerRegistry::get(algorithm).ok_or_else(|| {
        MajikSignatureError::validation(
            format!("No SignatureHandler is registered for {algorithm}"),
            Some("alg"),
        )
    })?;
    if private_key.len() != info.private_key_bytes {
        return Err(MajikSignatureError::key(format!(
            "Private key for {algorithm} must contain exactly {} bytes",
            info.private_key_bytes
        )));
    }

    match algorithm {
        "classic:ed25519" => {
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&private_key[..32]);
            let signing_key = SigningKey::from_bytes(&seed);
            Ok(signing_key.sign(message).to_bytes().to_vec())
        }
        "pq:ml-dsa-87" => {
            let mut secret = Zeroizing::new([0u8; ML_DSA_87_SECRET_KEY_LEN]);
            secret.copy_from_slice(private_key);
            let key = ml_dsa_87::PrivateKey::try_from_bytes(*secret).map_err(|error| {
                MajikSignatureError::key(format!("Invalid ML-DSA-87 secret key: {error}"))
            })?;
            key.try_sign(message, &[]).map(|signature| signature.to_vec()).map_err(|error| {
                MajikSignatureError::new(format!("ML-DSA-87 signing failed: {error}"))
            })
        }
        _ => unreachable!("handler lookup is authoritative"),
    }
}

fn verify_with_handler(
    algorithm: &str,
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> R<bool> {
    let info = SignatureHandlerRegistry::get(algorithm).ok_or_else(|| {
        MajikSignatureError::validation(
            format!("No SignatureHandler is registered for {algorithm}"),
            Some("alg"),
        )
    })?;
    if public_key.len() != info.public_key_bytes || signature.len() != info.signature_bytes {
        return Ok(false);
    }

    match algorithm {
        "classic:ed25519" => {
            let public: [u8; ED25519_PUBLIC_KEY_LEN] =
                public_key.try_into().map_err(|_| MajikSignatureError::verification("Invalid Ed25519 public key length"))?;
            let verifying_key = VerifyingKey::from_bytes(&public)
                .map_err(|_| MajikSignatureError::verification("Invalid Ed25519 public key"))?;
            let parsed = EdSignature::from_slice(signature)
                .map_err(|_| MajikSignatureError::verification("Invalid Ed25519 signature encoding"))?;
            Ok(verifying_key.verify_strict(message, &parsed).is_ok())
        }
        "pq:ml-dsa-87" => {
            let public: [u8; ML_DSA_87_PUBLIC_KEY_LEN] =
                public_key.try_into().map_err(|_| MajikSignatureError::verification("Invalid ML-DSA-87 public key length"))?;
            let key = ml_dsa_87::PublicKey::try_from_bytes(public)
                .map_err(|_| MajikSignatureError::verification("Invalid ML-DSA-87 public key"))?;
            let sig: [u8; ML_DSA_87_SIGNATURE_LEN] =
                signature.try_into().map_err(|_| MajikSignatureError::verification("Invalid ML-DSA-87 signature length"))?;
            Ok(key.verify(message, &sig, &[]))
        }
        _ => unreachable!("handler lookup is authoritative"),
    }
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
            return Err(MajikSignatureError::key(
                "MajikKey is locked. Call unlock() before signing.",
            ));
        }
        let defaults = SignOptionsV2::default();
        let options = options.unwrap_or(&defaults);
        let algorithms = options
            .algorithms
            .clone()
            .unwrap_or_else(|| DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| id.to_string()).collect());
        let algorithms = SignatureHandlerRegistry::resolve(&algorithms)?;

        let hash_algorithm = options.hash_algorithm.unwrap_or_default();
        let content_hash = MajikHash::digest(content, hash_algorithm).to_json();
        let timestamp = options.timestamp.clone().unwrap_or_else(now_iso);
        if timestamp.is_empty() || timestamp.len() > MAX_TIMESTAMP_CHARS {
            return Err(MajikSignatureError::validation(
                "timestamp must be a non-empty bounded ISO 8601 string",
                Some("timestamp"),
            ));
        }
        if let Some(content_type) = options.content_type.as_deref() {
            if content_type.len() > MAX_CONTENT_TYPE_CHARS {
                return Err(MajikSignatureError::validation(
                    "contentType exceeds the supported length",
                    Some("contentType"),
                ));
            }
        }
        if let Some(valid_until) = options.valid_until.as_deref() {
            if valid_until.is_empty() || valid_until.len() > MAX_TIMESTAMP_CHARS {
                return Err(MajikSignatureError::validation(
                    "validUntil must be a non-empty bounded ISO 8601 string",
                    Some("validUntil"),
                ));
            }
        }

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
            let info = SignatureHandlerRegistry::get(algorithm).expect("resolved handler exists");
            if public_key.len() != info.public_key_bytes {
                return Err(MajikSignatureError::key(format!(
                    "Public key for {algorithm} must contain exactly {} bytes",
                    info.public_key_bytes
                )));
            }
            keys.push(SignerKeyEntry {
                id: algorithm.clone(),
                public_key: bytes_to_base64(&public_key),
            });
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
        };

        let payload = build_signing_payload_v2(&unsigned)?;
        let mut signatures = Vec::with_capacity(algorithms.len());
        for algorithm in &algorithms {
            let key_id = resolve_key_id(algorithm)?;
            let private_key = key.get_private_key(key_id).map_err(|error| {
                MajikSignatureError::key_with_cause(
                    format!("Failed to read private key for {algorithm}"),
                    error,
                )
            })?;
            let signature = sign_with_handler(algorithm, &payload, &private_key)?;
            let info = SignatureHandlerRegistry::get(algorithm).expect("resolved handler exists");
            if signature.len() != info.signature_bytes {
                return Err(MajikSignatureError::new(format!(
                    "SignatureHandler {algorithm} returned an invalid signature length"
                )));
            }
            signatures.push(SignatureEntry {
                alg: algorithm.clone(),
                signature: B64.encode(signature),
            });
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

        let payload = build_signing_payload_v2(&self.data)?;
        for signature_entry in &self.data.signatures {
            let info = SignatureHandlerRegistry::get(&signature_entry.alg).ok_or_else(|| {
                MajikSignatureError::validation(
                    format!("No SignatureHandler is registered for {}", signature_entry.alg),
                    Some("signatures.alg"),
                )
            })?;
            let key_entry = expected_keys.iter().find(|entry| entry.id == signature_entry.alg)
                .ok_or_else(|| MajikSignatureError::validation(
                    format!("Trusted signer has no public key for {}", signature_entry.alg),
                    Some("keys"),
                ))?;
            let public_key = decode_canonical_base64(
                &key_entry.public_key,
                "keys.publicKey",
                info.public_key_bytes,
            )?;
            let signature = decode_canonical_base64(
                &signature_entry.signature,
                "signatures.signature",
                info.signature_bytes,
            )?;
            if !verify_with_handler(&signature_entry.alg, &payload, &signature, &public_key)? {
                return Ok(invalid(
                    Some(format!("Invalid {} signature", info.name)),
                    None,
                ));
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
                return Ok(invalid(
                    Some(format!("Signature expired at {valid_until}")),
                    Some(true),
                ));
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
    if record.version != 2 {
        return Err(MajikSignatureError::validation(
            "V2 signature record version must be 2",
            Some("version"),
        ));
    }
    if record.payload_version != 1 && record.payload_version != 2 {
        return Err(MajikSignatureError::validation(
            "payloadVersion must be 1 or 2",
            Some("payloadVersion"),
        ));
    }
    if record.signer_id.is_empty() || record.signer_id.len() > MAX_SIGNER_ID_CHARS {
        return Err(MajikSignatureError::validation(
            "signerId must be a non-empty bounded string",
            Some("signerId"),
        ));
    }
    if record.timestamp.is_empty() || record.timestamp.len() > MAX_TIMESTAMP_CHARS {
        return Err(MajikSignatureError::validation(
            "timestamp must be a non-empty bounded string",
            Some("timestamp"),
        ));
    }
    if record.content_type.as_ref().is_some_and(|value| value.len() > MAX_CONTENT_TYPE_CHARS) {
        return Err(MajikSignatureError::validation(
            "contentType exceeds the supported length",
            Some("contentType"),
        ));
    }
    let hash = MajikHash::from_json(&record.content_hash)?;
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
        let info = SignatureHandlerRegistry::get(&entry.id).expect("resolved key id");
        decode_canonical_base64(&entry.public_key, "keys.publicKey", info.public_key_bytes)?;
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
        let info = SignatureHandlerRegistry::get(&entry.alg).expect("resolved signature id");
        decode_canonical_base64(&entry.signature, "signatures.signature", info.signature_bytes)?;
    }

    if let Some(value) = record.allowlist_hash.as_ref() {
        MajikHash::from_json(value)?;
    }
    if let Some(value) = record.version_chain_hash.as_ref() {
        MajikHash::from_json(value)?;
    }
    if let Some(value) = record.session_context_hash.as_ref() {
        MajikHash::from_json(value)?;
    }
    if let Some(value) = record.policy_hash.as_ref() {
        MajikHash::from_json(value)?;
    }
    let _ = hash;
    Ok(())
}
