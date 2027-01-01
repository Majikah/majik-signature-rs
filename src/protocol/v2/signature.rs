use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ciborium::value::Value;
use jiff::Timestamp;
use majik_key::{KeyId, MajikKey};
use std::io::Read;
use zeroize::Zeroizing;

use crate::core::cbor::{decode_cbor, encode_cbor};
use crate::core::constants::{
    MAX_ENVELOPE_BYTES, MAX_SIGNATURE_ALGORITHMS_PER_RECORD, MAX_SIGNER_ID_CHARS, MAX_TSA_FIELD_CHARS,
    MAX_TSA_SIGNATURE_NESTING,
};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::streaming::{hash_reader_with_algorithm, StreamingHashOptions};
use crate::core::hash::{bytes_to_base64, HashAlgorithmId, HashValidator, MajikHash, MajikHashJSON};
use crate::core::payload::{
    build_signature_attestation_bytes, build_signature_attestation_bytes_v2, build_signing_payload,
    build_signing_payload_v2, build_tsa_canonical_bytes, build_tsa_canonical_bytes_v2, PayloadFields,
    PayloadFieldsV2,
};
use crate::core::signature::{MajikSignatureHandler, SignatureHandlerRegistry, SignatureValidator};
use crate::core::time::now_iso;
use crate::core::validator::CoreSignatureValidator;
use crate::protocol::v1::types::TsaDigestScope;
use crate::protocol::v1::types::{
    MajikSignatureJSON, MajikTimestamp, MajikTsaIdentity, MajikTsaPayload, TsaDigest,
};
use crate::protocol::v2::types::{
    ExpectedSignerV2, MajikSignatureCompactV2JSON, MajikSignatureV2JSON, MajikTimestampV2, MajikTsaPayloadV2,
    MajikTsaRequestV2, SignOptionsV2, SignTsaOptionsV2, SignatureEntry, SignerKeyEntry, TsaDigestV2,
    TsaIdentityV2, TsaVerificationResultV2, VerificationResultV2,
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

/// Build the exact canonical payload for either a native V2 record or a
/// migrated legacy V1 record. Migration changes the container model only.
fn build_record_signing_payload(record: &MajikSignatureV2JSON) -> R<Vec<u8>> {
    if record.payload_version == 1 {
        let content_hash = MajikHash::from_json(&record.content_hash)?.to_base64();
        let allowlist_hash = record
            .allowlist_hash
            .as_ref()
            .map(MajikHash::from_json)
            .transpose()?
            .map(|hash| hash.to_base64());
        let version_chain_hash = record
            .version_chain_hash
            .as_ref()
            .map(MajikHash::from_json)
            .transpose()?
            .map(|hash| hash.to_base64());
        let session_context_hash = record
            .session_context_hash
            .as_ref()
            .map(MajikHash::from_json)
            .transpose()?
            .map(|hash| hash.to_base64());
        return Ok(build_signing_payload(&PayloadFields {
            signer_id: &record.signer_id,
            timestamp: &record.timestamp,
            content_hash: &content_hash,
            content_type: record.content_type.as_deref(),
            allowlist_hash: allowlist_hash.as_deref(),
            valid_until: record.valid_until.as_deref(),
            version_chain_hash: version_chain_hash.as_deref(),
            session_context_hash: session_context_hash.as_deref(),
        }));
    }

    let algorithms = record.keys.iter().map(|entry| entry.id.clone()).collect::<Vec<_>>();
    Ok(build_signing_payload_v2(&PayloadFieldsV2 {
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
    }))
}

fn legacy_sha256_to_base64(value: &MajikHashJSON, field: &str) -> R<String> {
    let hash = MajikHash::from_json(value)?;
    if hash.alg() != HashAlgorithmId::Sha256 {
        return Err(MajikSignatureError::validation(
            format!("{field} on a migrated V1 record must use SHA-256"),
            Some(field),
        ));
    }
    Ok(hash.to_base64())
}

/// Reconstruct the original V1 signing record for legacy signature-scope
/// TSA attestations. Migrated V1 records retain their original wire semantics.
fn legacy_signature_json_from_v2(record: &MajikSignatureV2JSON) -> R<MajikSignatureJSON> {
    if record.payload_version != 1 || record.policy_hash.is_some() {
        return Err(MajikSignatureError::validation(
            "A legacy V1 signature attestation requires payloadVersion 1 without a V2 policy hash",
            Some("payloadVersion"),
        ));
    }
    if record.keys.len() != 2 || record.signatures.len() != 2 {
        return Err(MajikSignatureError::validation(
            "A migrated V1 signature must retain its Ed25519 and ML-DSA-87 key/signature pair",
            Some("signatures"),
        ));
    }
    let ed_public_key = record
        .keys
        .iter()
        .find(|entry| entry.id == "classic:ed25519")
        .map(|entry| entry.public_key.clone())
        .ok_or_else(|| {
            MajikSignatureError::validation("Migrated V1 record is missing its Ed25519 key", Some("keys"))
        })?;
    let ml_dsa_public_key = record
        .keys
        .iter()
        .find(|entry| entry.id == "pq:ml-dsa-87")
        .map(|entry| entry.public_key.clone())
        .ok_or_else(|| {
            MajikSignatureError::validation("Migrated V1 record is missing its ML-DSA-87 key", Some("keys"))
        })?;
    let ed_signature = record
        .signatures
        .iter()
        .find(|entry| entry.alg == "classic:ed25519")
        .map(|entry| entry.signature.clone())
        .ok_or_else(|| {
            MajikSignatureError::validation(
                "Migrated V1 record is missing its Ed25519 signature",
                Some("signatures"),
            )
        })?;
    let ml_dsa_signature = record
        .signatures
        .iter()
        .find(|entry| entry.alg == "pq:ml-dsa-87")
        .map(|entry| entry.signature.clone())
        .ok_or_else(|| {
            MajikSignatureError::validation(
                "Migrated V1 record is missing its ML-DSA-87 signature",
                Some("signatures"),
            )
        })?;

    Ok(MajikSignatureJSON {
        version: 1,
        signer_id: record.signer_id.clone(),
        signer_ed_public_key: ed_public_key,
        signer_ml_dsa_public_key: ml_dsa_public_key,
        content_hash: legacy_sha256_to_base64(&record.content_hash, "contentHash")?,
        content_type: record.content_type.clone(),
        timestamp: record.timestamp.clone(),
        ed_signature,
        ml_dsa_signature,
        allowlist_hash: record
            .allowlist_hash
            .as_ref()
            .map(|value| legacy_sha256_to_base64(value, "allowlistHash"))
            .transpose()?,
        valid_until: record.valid_until.clone(),
        version_chain_hash: record
            .version_chain_hash
            .as_ref()
            .map(|value| legacy_sha256_to_base64(value, "versionChainHash"))
            .transpose()?,
        session_context_hash: record
            .session_context_hash
            .as_ref()
            .map(|value| legacy_sha256_to_base64(value, "sessionContextHash"))
            .transpose()?,
        tsa: None,
    })
}

fn legacy_tsa_payload_from_v2(timestamp: &MajikTimestampV2) -> R<MajikTsaPayload> {
    let digest = MajikHash::from_json(&timestamp.payload.digest.hash)?;
    if digest.alg() != HashAlgorithmId::Sha256 {
        return Err(MajikSignatureError::validation(
            "A migrated V1 TSA payload must retain SHA-256",
            Some("tsa.payload.digest"),
        ));
    }
    Ok(MajikTsaPayload {
        digest: TsaDigest {
            algorithm: "SHA-256".to_string(),
            value: digest.to_base64(),
            scope: timestamp.payload.digest.scope,
        },
        nonce: timestamp.payload.nonce.clone(),
        timestamp: timestamp.payload.timestamp.clone(),
        tsa: MajikTsaIdentity {
            id: timestamp.payload.tsa.id.clone(),
            signer_fingerprint: timestamp.payload.tsa.signer_fingerprint.clone(),
        },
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
        let defaults = SignOptionsV2::default();
        let options = options.unwrap_or(&defaults);
        let hash_algorithm = options.hash_algorithm.unwrap_or_default();
        Self::sign_digest(MajikHash::digest(content, hash_algorithm), key, Some(options))
    }

    /// Sign a reader without materializing its complete content.
    pub fn sign_reader<Rd: Read>(
        reader: &mut Rd,
        key: &MajikKey,
        options: Option<&SignOptionsV2>,
    ) -> R<Self> {
        let mut streaming = StreamingHashOptions::default();
        Self::sign_reader_with_options(reader, key, options, &mut streaming)
    }

    /// Configurable bounded-memory signing with limits, cancellation, and progress.
    pub fn sign_reader_with_options<Rd: Read + ?Sized>(
        reader: &mut Rd,
        key: &MajikKey,
        options: Option<&SignOptionsV2>,
        streaming: &mut StreamingHashOptions<'_>,
    ) -> R<Self> {
        let defaults = SignOptionsV2::default();
        let options = options.unwrap_or(&defaults);
        let algorithm = options.hash_algorithm.unwrap_or_default();
        let result = hash_reader_with_algorithm(reader, algorithm, streaming)?;
        Self::sign_digest(result.hash, key, Some(options))
    }

    /// Alias for the protocol handler's streaming-sign operation.
    pub fn sign_stream<Rd: Read + ?Sized>(
        reader: &mut Rd,
        key: &MajikKey,
        options: Option<&SignOptionsV2>,
        streaming: &mut StreamingHashOptions<'_>,
    ) -> R<Self> {
        Self::sign_reader_with_options(reader, key, options, streaming)
    }

    pub(crate) fn sign_digest(
        content_hash: MajikHash,
        key: &MajikKey,
        options: Option<&SignOptionsV2>,
    ) -> R<Self> {
        if key.is_locked() {
            return Err(MajikSignatureError::key("MajikKey is locked. Call unlock() before signing."));
        }
        let defaults = SignOptionsV2::default();
        let options = options.unwrap_or(&defaults);
        let algorithms = options.algorithms.clone().unwrap_or_else(|| {
            crate::core::signature::DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| id.to_string()).collect()
        });
        let algorithms = SignatureHandlerRegistry::resolve(&algorithms)?;
        let content_hash = content_hash.to_json();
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
        let payload = build_record_signing_payload(&unsigned)?;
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

    /// Create a signer descriptor from a MajikKey using the default or selected signature algorithms.
    pub fn expected_signer_from_key(key: &MajikKey, algorithms: Option<&[String]>) -> R<ExpectedSignerV2> {
        let selected = algorithms.map(|items| items.to_vec()).unwrap_or_else(|| {
            crate::core::signature::DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| id.to_string()).collect()
        });
        ExpectedSignerV2::from_majik_key(key, &selected)
    }

    /// Sign an already-computed algorithm-tagged digest without re-hashing its bytes.
    pub fn sign_hash(hash: MajikHash, key: &MajikKey, options: Option<&SignOptionsV2>) -> R<Self> {
        if let Some(options) = options {
            if options.hash_algorithm.is_some_and(|algorithm| algorithm != hash.alg()) {
                return Err(MajikSignatureError::validation(
                    "hashAlgorithm must match the algorithm already used by the supplied digest",
                    Some("hashAlgorithm"),
                ));
            }
        }
        Self::sign_digest(hash, key, options)
    }

    /// Verify the signed digest commitment and its algorithm-tagged digest value.
    ///
    /// This does not prove which bytes produced the digest; use the file/content
    /// verifier when the original content is available.
    pub fn verify_digest(
        digest: &MajikHash,
        signature: &Self,
        expected_signer: &ExpectedSignerV2,
        now: Option<Timestamp>,
    ) -> R<VerificationResultV2> {
        let mut result = signature.verify_commitment(expected_signer, now)?;
        let signed_digest = signature.content_hash()?;
        if !signed_digest.equals(digest) {
            result.valid = false;
            result.reason = Some("Provided digest does not match the signature contentHash".into());
        }
        Ok(result)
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

    /// Encode this V2 record as the TypeScript-compatible CBOR wire map.
    pub fn to_cbor(&self) -> R<Vec<u8>> {
        let value = signature_json_to_cbor_value(&self.data, 0)?;
        encode_cbor(&value).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Unable to encode V2 signature CBOR", error)
        })
    }

    /// Decode and structurally validate a TypeScript-compatible V2 CBOR record.
    pub fn from_cbor(input: &[u8]) -> R<Self> {
        let value = decode_cbor(input).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Malformed V2 signature CBOR", error)
        })?;
        let json = signature_cbor_value_to_json(&value, 0)?;
        Self::from_json(json)
    }

    /// Return the V2 schema version.
    pub fn version(&self) -> u8 {
        self.data.version
    }

    /// Return the canonical signing-payload version (1 for migrated V1 evidence).
    pub fn payload_version(&self) -> u8 {
        self.data.payload_version
    }

    /// Return the signer fingerprint.
    pub fn signer_id(&self) -> &str {
        &self.data.signer_id
    }

    /// Return the embedded public-key entries. These are not trusted merely
    /// because they are present in the record.
    pub fn keys(&self) -> &[SignerKeyEntry] {
        &self.data.keys
    }

    /// Return the algorithm-tagged content hash.
    pub fn content_hash(&self) -> R<MajikHash> {
        MajikHash::from_json(&self.data.content_hash)
    }

    /// Return the optional content/media type included in the signing payload.
    pub fn content_type(&self) -> Option<&str> {
        self.data.content_type.as_deref()
    }

    /// Return the timestamp string included in the canonical signing payload.
    pub fn timestamp(&self) -> &str {
        &self.data.timestamp
    }

    /// Return the algorithm-tagged signatures over this record's canonical payload.
    pub fn signatures(&self) -> &[SignatureEntry] {
        &self.data.signatures
    }

    /// Return the optional legacy/V2 allowlist commitment.
    pub fn allowlist_hash(&self) -> R<Option<MajikHash>> {
        self.data.allowlist_hash.as_ref().map(MajikHash::from_json).transpose()
    }

    /// Return the optional expiry timestamp.
    pub fn valid_until(&self) -> Option<&str> {
        self.data.valid_until.as_deref()
    }

    /// Return the optional revision-chain commitment.
    pub fn version_chain_hash(&self) -> R<Option<MajikHash>> {
        self.data.version_chain_hash.as_ref().map(MajikHash::from_json).transpose()
    }

    /// Return the optional SignRoom session-context commitment.
    pub fn session_context_hash(&self) -> R<Option<MajikHash>> {
        self.data.session_context_hash.as_ref().map(MajikHash::from_json).transpose()
    }

    /// Return the optional V2 envelope-policy commitment.
    pub fn policy_hash(&self) -> R<Option<MajikHash>> {
        self.data.policy_hash.as_ref().map(MajikHash::from_json).transpose()
    }

    /// Return the optional attached TSA token. Presence alone does not establish TSA trust.
    pub fn tsa(&self) -> Option<&MajikTimestampV2> {
        self.data.tsa.as_deref()
    }

    /// Return whether an attached TSA token is present.
    pub fn has_tsa(&self) -> bool {
        self.data.tsa.is_some()
    }

    /// Extract the public-key set for rehydration or verification.
    ///
    /// The returned keys remain untrusted input; authenticate the signer
    /// fingerprint and key material through an independent trust source.
    pub fn extract_public_keys(&self) -> ExpectedSignerV2 {
        ExpectedSignerV2 { signer_id: self.data.signer_id.clone(), keys: self.data.keys.clone() }
    }

    /// Return the sorted algorithms represented in this record.
    pub fn algorithms(&self) -> Vec<String> {
        self.data.signatures.iter().map(|entry| entry.alg.clone()).collect()
    }

    /// Check whether this record has elapsed its optional validity deadline.
    /// The deadline is considered elapsed only when now is strictly later
    /// than validUntil, matching the TypeScript SDK's Date comparison.
    pub fn is_expired(&self, now: Option<Timestamp>) -> bool {
        match self.data.valid_until.as_deref().and_then(crate::core::time::parse_iso_millis) {
            Some(expiry) => crate::core::time::resolve_now(now).as_millisecond() > expiry,
            None => false,
        }
    }

    /// Return whether the record passes structural validation without checking signatures.
    pub fn is_valid(&self) -> bool {
        self.validate().is_ok()
    }

    /// Return the compact V2 representation without embedded public keys.
    ///
    /// The complete signer key set must be resolved independently before this
    /// value can be rehydrated or verified.
    pub fn to_compact(&self) -> MajikSignatureCompactV2JSON {
        MajikSignatureCompactV2JSON {
            v: 2,
            payload_version: self.data.payload_version,
            signer_id: self.data.signer_id.clone(),
            content_hash: self.data.content_hash.clone(),
            content_type: self.data.content_type.clone(),
            timestamp: self.data.timestamp.clone(),
            signatures: self.data.signatures.clone(),
            allowlist_hash: self.data.allowlist_hash.clone(),
            valid_until: self.data.valid_until.clone(),
            version_chain_hash: self.data.version_chain_hash.clone(),
            session_context_hash: self.data.session_context_hash.clone(),
            policy_hash: self.data.policy_hash.clone(),
        }
    }

    /// Rehydrate compact signature data using a complete, independently trusted
    /// signer key set. Public keys are never accepted from the compact payload.
    pub fn from_compact(compact: MajikSignatureCompactV2JSON, expected_signer: &ExpectedSignerV2) -> R<Self> {
        if compact.v != 2 || compact.signer_id != expected_signer.signer_id {
            return Err(MajikSignatureError::validation(
                "V2 compact signature signer identity does not match the trusted key set",
                Some("signerId"),
            ));
        }
        if expected_signer.keys.is_empty() {
            return Err(MajikSignatureError::validation(
                "from_compact requires the signer's complete public-key set",
                Some("keys"),
            ));
        }

        let mut key_ids = expected_signer.keys.iter().map(|entry| entry.id.as_str()).collect::<Vec<_>>();
        let mut signature_ids = compact.signatures.iter().map(|entry| entry.alg.as_str()).collect::<Vec<_>>();
        key_ids.sort_unstable();
        signature_ids.sort_unstable();
        if key_ids.len() != signature_ids.len() || key_ids != signature_ids {
            return Err(MajikSignatureError::validation(
                "V2 compact signature algorithms do not match the supplied trusted key set",
                Some("signatures"),
            ));
        }

        Self::from_json(MajikSignatureV2JSON {
            version: 2,
            payload_version: compact.payload_version,
            signer_id: compact.signer_id,
            keys: expected_signer.keys.clone(),
            content_hash: compact.content_hash,
            content_type: compact.content_type,
            timestamp: compact.timestamp,
            signatures: compact.signatures,
            allowlist_hash: compact.allowlist_hash,
            valid_until: compact.valid_until,
            version_chain_hash: compact.version_chain_hash,
            session_context_hash: compact.session_context_hash,
            policy_hash: compact.policy_hash,
            tsa: None,
        })
    }

    /// Serialize the full JSON record as canonical Base64-encoded UTF-8 JSON.
    pub fn serialize(&self) -> R<String> {
        let bytes = serde_json::to_vec(&self.data).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Unable to serialize V2 signature JSON", error)
        })?;
        Ok(B64.encode(bytes))
    }

    /// Alias for serialize(), matching the TypeScript record's string conversion.
    pub fn to_string(&self) -> R<String> {
        self.serialize()
    }

    /// Parse the canonical Base64 JSON representation emitted by serialize().
    pub fn deserialize(input: &str) -> R<Self> {
        if input.is_empty() || input.len() > MAX_ENVELOPE_BYTES * 2 {
            return Err(MajikSignatureError::serialization(
                "Base64 signature input is empty or exceeds the configured size limit",
            ));
        }
        let bytes = B64.decode(input).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Base64 signature input is malformed", error)
        })?;
        if B64.encode(&bytes) != input {
            return Err(MajikSignatureError::serialization("Base64 signature input is not canonical"));
        }
        let json: MajikSignatureV2JSON = serde_json::from_slice(&bytes).map_err(|error| {
            MajikSignatureError::serialization_with_cause(
                "Decoded signature payload is not valid V2 JSON",
                error,
            )
        })?;
        Self::from_json(json)
    }

    /// Parse a legacy V1 signature into the V2 model without re-signing it.
    ///
    /// The original payloadVersion is retained as 1, so verification uses the
    /// legacy canonical signing payload rather than silently changing evidence.
    pub fn from_legacy_json(input: &MajikSignatureJSON) -> R<Self> {
        let legacy = crate::protocol::v1::signature::MajikSignature::from_json(input)?;
        let _ = legacy;
        Self::from_json(legacy_signature_to_v2(input, 0)?)
    }

    /// Convert a legacy V1 TSA token to the V2 token model without changing its
    /// signed payload or signature bytes.
    pub fn from_legacy_tsa(input: &MajikTimestamp) -> R<MajikTimestampV2> {
        legacy_timestamp_to_v2(input, 0)
    }

    /// Verify the canonical signature commitment without possessing the original
    /// content bytes. This verifies signer trust and signature math, but does not
    /// establish that any particular file matches the signed content hash.
    pub fn verify_commitment(
        &self,
        expected_signer: &ExpectedSignerV2,
        now: Option<Timestamp>,
    ) -> R<VerificationResultV2> {
        validate_record_shape(&self.data)?;
        let invalid = |reason: String, expired: Option<bool>| VerificationResultV2 {
            valid: false,
            signer_id: Some(self.data.signer_id.clone()),
            content_hash: Some(self.data.content_hash.clone()),
            algorithms: Some(self.algorithms()),
            timestamp: self.data.timestamp.clone(),
            content_type: self.data.content_type.clone(),
            expired,
            reason: Some(reason),
        };

        if expected_signer.signer_id != self.data.signer_id {
            return Ok(invalid("Trusted signer fingerprint does not match signature signerId".into(), None));
        }
        let mut expected_keys = expected_signer.keys.clone();
        expected_keys.sort_by(|left, right| left.id.cmp(&right.id));
        let mut embedded_keys = self.data.keys.clone();
        embedded_keys.sort_by(|left, right| left.id.cmp(&right.id));
        if expected_keys != embedded_keys {
            return Ok(invalid(
                "Supplied trusted public keys do not exactly match the V2 signer key set".into(),
                None,
            ));
        }

        let payload = build_record_signing_payload(&self.data)?;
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
                return Ok(invalid(format!("Invalid {} signature", info.name), None));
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
            if now.unwrap_or_else(Timestamp::now) > expiry {
                return Ok(invalid(format!("Signature expired at {valid_until}"), Some(true)));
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
        Ok(MajikTsaRequestV2 { digest: TsaDigestV2 { hash: hash.to_json(), scope: Some(scope) } })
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
        MajikHash::from_json(&request.digest.hash)?;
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

        let payload =
            MajikTsaPayloadV2 { digest: request.digest.clone(), nonce, timestamp: timestamp.clone(), tsa };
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
        if timestamp.payload_version == 1
            && (timestamp.payload.digest.scope == Some(TsaDigestScope::Signature)
                || self.content_hash()?.alg() != HashAlgorithmId::Sha256)
        {
            return Err(MajikSignatureError::validation(
                "A migrated v1 TSA token can only attest SHA-256 content scope on a v2 signature",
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
    pub fn verify_tsa(&self, trusted_tsa_signer: Option<&ExpectedSignerV2>) -> R<TsaVerificationResultV2> {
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
            return Ok(base(Some("TSA identity fingerprint does not match the embedded TSA signer".into())));
        }

        let declared_digest = MajikHash::from_json(&timestamp.payload.digest.hash)?;
        let (expected_digest, canonical) = if timestamp.payload_version == 1 {
            // A migrated V1 TSA token keeps its original V1 digest, attestation,
            // domain separator, field names, and canonical JSON bytes.
            if declared_digest.alg() != HashAlgorithmId::Sha256 {
                return Err(MajikSignatureError::validation(
                    "A migrated V1 TSA payload must retain SHA-256",
                    Some("tsa.payload.digest"),
                ));
            }
            let scope = timestamp.payload.digest.scope.unwrap_or(TsaDigestScope::Content);
            let expected = match scope {
                TsaDigestScope::Content => self.content_hash()?,
                TsaDigestScope::Signature => {
                    let legacy_record = legacy_signature_json_from_v2(&self.data)?;
                    MajikHash::digest(
                        &build_signature_attestation_bytes(&legacy_record),
                        HashAlgorithmId::Sha256,
                    )
                }
            };
            let legacy_payload = legacy_tsa_payload_from_v2(timestamp)?;
            (expected, build_tsa_canonical_bytes(&legacy_payload))
        } else {
            let expected = match timestamp.payload.digest.scope.unwrap_or(TsaDigestScope::Content) {
                TsaDigestScope::Content => self.content_hash()?,
                TsaDigestScope::Signature => MajikHash::digest(
                    &build_signature_attestation_bytes_v2(&self.data),
                    declared_digest.alg(),
                ),
            };
            (expected, build_tsa_canonical_bytes_v2(&timestamp.payload))
        };
        if !expected_digest.equals(&declared_digest) {
            let reason = if timestamp.payload.digest.scope == Some(TsaDigestScope::Signature) {
                if timestamp.payload_version == 1 {
                    "TSA digest does not match the canonical legacy V1 signature attestation"
                } else {
                    "TSA digest does not match the canonical V2 signature attestation"
                }
            } else {
                "TSA digest does not match the signed content hash"
            };
            return Ok(base(Some(reason.into())));
        }
        let token_record = Self::from_json((*timestamp.signature).clone())?;
        let embedded_signer = ExpectedSignerV2 {
            signer_id: timestamp.signature.signer_id.clone(),
            keys: timestamp.signature.keys.clone(),
        };
        let expected_signer = trusted_tsa_signer.unwrap_or(&embedded_signer);
        if expected_signer.signer_id != timestamp.payload.tsa.signer_fingerprint {
            return Ok(base(Some("TSA identity does not match the trusted TSA signer fingerprint".into())));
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

    /// Verify reader content without materializing the complete input.
    pub fn verify_reader<Rd: Read>(
        &self,
        reader: &mut Rd,
        expected_signer: &ExpectedSignerV2,
        now: Option<Timestamp>,
    ) -> R<VerificationResultV2> {
        let mut streaming = StreamingHashOptions::default();
        self.verify_reader_with_options(reader, expected_signer, now, &mut streaming)
    }

    /// Configurable bounded-memory verification with limits, cancellation, and progress.
    pub fn verify_reader_with_options<Rd: Read + ?Sized>(
        &self,
        reader: &mut Rd,
        expected_signer: &ExpectedSignerV2,
        now: Option<Timestamp>,
        streaming: &mut StreamingHashOptions<'_>,
    ) -> R<VerificationResultV2> {
        validate_record_shape(&self.data)?;
        let expected_hash = MajikHash::from_json(&self.data.content_hash)?;
        let streamed = hash_reader_with_algorithm(reader, expected_hash.alg(), streaming)?;
        if !expected_hash.equals(&streamed.hash) {
            return Ok(VerificationResultV2 {
                valid: false,
                signer_id: Some(self.data.signer_id.clone()),
                content_hash: Some(self.data.content_hash.clone()),
                algorithms: Some(self.algorithms()),
                timestamp: self.data.timestamp.clone(),
                content_type: self.data.content_type.clone(),
                expired: None,
                reason: Some("Streamed content hash does not match".into()),
            });
        }
        self.verify_commitment(expected_signer, now)
    }

    /// Alias for the protocol handler's streaming-verify operation.
    pub fn verify_stream<Rd: Read + ?Sized>(
        &self,
        reader: &mut Rd,
        expected_signer: &ExpectedSignerV2,
        now: Option<Timestamp>,
        streaming: &mut StreamingHashOptions<'_>,
    ) -> R<VerificationResultV2> {
        self.verify_reader_with_options(reader, expected_signer, now, streaming)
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

        let payload = build_record_signing_payload(&self.data)?;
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

fn legacy_signature_to_v2(input: &MajikSignatureJSON, depth: usize) -> R<MajikSignatureV2JSON> {
    if depth > MAX_TSA_SIGNATURE_NESTING {
        return Err(MajikSignatureError::validation(
            "Legacy TSA signature nesting exceeds the maximum depth",
            Some("tsa"),
        ));
    }
    let hash = MajikHash::from_legacy_base64(&input.content_hash, HashAlgorithmId::Sha256)?.to_json();
    let allowlist_hash = input
        .allowlist_hash
        .as_deref()
        .map(|value| MajikHash::from_legacy_base64(value, HashAlgorithmId::Sha256).map(|hash| hash.to_json()))
        .transpose()?;
    let version_chain_hash = input
        .version_chain_hash
        .as_deref()
        .map(|value| MajikHash::from_legacy_base64(value, HashAlgorithmId::Sha256).map(|hash| hash.to_json()))
        .transpose()?;
    let session_context_hash = input
        .session_context_hash
        .as_deref()
        .map(|value| MajikHash::from_legacy_base64(value, HashAlgorithmId::Sha256).map(|hash| hash.to_json()))
        .transpose()?;

    let tsa = input
        .tsa
        .as_ref()
        .map(|timestamp| legacy_timestamp_to_v2(timestamp, depth + 1).map(Box::new))
        .transpose()?;
    let mut keys = vec![
        SignerKeyEntry { id: "classic:ed25519".to_string(), public_key: input.signer_ed_public_key.clone() },
        SignerKeyEntry { id: "pq:ml-dsa-87".to_string(), public_key: input.signer_ml_dsa_public_key.clone() },
    ];
    keys.sort_by(|left, right| left.id.cmp(&right.id));
    let mut signatures = vec![
        SignatureEntry { alg: "classic:ed25519".to_string(), signature: input.ed_signature.clone() },
        SignatureEntry { alg: "pq:ml-dsa-87".to_string(), signature: input.ml_dsa_signature.clone() },
    ];
    signatures.sort_by(|left, right| left.alg.cmp(&right.alg));

    Ok(MajikSignatureV2JSON {
        version: 2,
        payload_version: 1,
        signer_id: input.signer_id.clone(),
        keys,
        content_hash: hash,
        content_type: input.content_type.clone(),
        timestamp: input.timestamp.clone(),
        signatures,
        allowlist_hash,
        valid_until: input.valid_until.clone(),
        version_chain_hash,
        session_context_hash,
        policy_hash: None,
        tsa,
    })
}

fn legacy_timestamp_to_v2(input: &MajikTimestamp, depth: usize) -> R<MajikTimestampV2> {
    if depth > MAX_TSA_SIGNATURE_NESTING {
        return Err(MajikSignatureError::validation(
            "Legacy TSA signature nesting exceeds the maximum depth",
            Some("tsa"),
        ));
    }
    if input.payload.digest.algorithm != "SHA-256" {
        return Err(MajikSignatureError::validation(
            "Legacy TSA digest algorithm must be SHA-256",
            Some("tsa.payload.digest.algorithm"),
        ));
    }
    let hash = MajikHash::from_legacy_base64(&input.payload.digest.value, HashAlgorithmId::Sha256)?.to_json();
    let signature = legacy_signature_to_v2(&input.signature, depth + 1)?;
    Ok(MajikTimestampV2 {
        version: 2,
        payload_version: 1,
        id: input.id.clone(),
        payload: MajikTsaPayloadV2 {
            digest: TsaDigestV2 { hash, scope: input.payload.digest.scope },
            nonce: input.payload.nonce.clone(),
            timestamp: input.payload.timestamp.clone(),
            tsa: TsaIdentityV2 {
                id: input.payload.tsa.id.clone(),
                signer_fingerprint: input.payload.tsa.signer_fingerprint.clone(),
            },
        },
        signature: Box::new(signature),
    })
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
    if timestamp.version != 2 || !matches!(timestamp.payload_version, 1 | 2) {
        return Err(MajikSignatureError::validation(
            "V2 TSA token version must be 2 and payloadVersion must be 1 or 2",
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
    let digest = MajikHash::from_json(&timestamp.payload.digest.hash)?;
    if timestamp.payload_version == 1 && digest.alg() != HashAlgorithmId::Sha256 {
        return Err(MajikSignatureError::validation(
            "A migrated V1 TSA payload must retain SHA-256",
            Some("tsa.payload.digest"),
        ));
    }
    // TypeScript recursively parses the TSA signing record before rejecting
    // its nested TSA field. Keep that order so excessive depth is still
    // reported before the more specific nested-token shape error.
    validate_record_shape_at_depth(&timestamp.signature, depth)?;
    if timestamp.signature.tsa.is_some() {
        return Err(MajikSignatureError::validation(
            "A TSA signing record must not contain a nested TSA token",
            Some("tsa.signature.tsa"),
        ));
    }
    Ok(())
}

fn cbor_map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(entries.into_iter().map(|(key, value)| (Value::Text(key.to_string()), value)).collect())
}

fn cbor_text(value: &str) -> Value {
    Value::Text(value.to_string())
}

fn cbor_bytes(value: &str, field: &str) -> R<Value> {
    let bytes = B64.decode(value).map_err(|error| {
        MajikSignatureError::validation_with_cause(
            format!("{field} must be canonical Base64"),
            Some(field),
            MajikSignatureError::with_cause("Base64 decoding failed", error),
        )
    })?;
    if B64.encode(&bytes) != value {
        return Err(MajikSignatureError::validation(
            format!("{field} must be canonical Base64"),
            Some(field),
        ));
    }
    Ok(Value::Bytes(bytes))
}

fn cbor_hash(value: &MajikHashJSON) -> R<Value> {
    let hash = MajikHash::from_json(value)?;
    Ok(cbor_map(vec![("alg", cbor_text(hash.alg().as_str())), ("hash", Value::Bytes(hash.to_bytes()))]))
}

fn cbor_map_get<'a>(value: &'a Value, key: &str, field: &str) -> R<Option<&'a Value>> {
    let Value::Map(entries) = value else {
        return Err(MajikSignatureError::serialization(format!("{field} must be a CBOR map")));
    };
    Ok(entries.iter().find_map(|(k, v)| match k {
        Value::Text(name) if name == key => Some(v),
        _ => None,
    }))
}

fn cbor_required_text(value: &Value, field: &str) -> R<String> {
    match value {
        Value::Text(text) if !text.is_empty() => Ok(text.clone()),
        _ => Err(MajikSignatureError::serialization(format!("{field} must be a non-empty CBOR text string"))),
    }
}

fn cbor_required_bytes(value: &Value, field: &str) -> R<String> {
    match value {
        Value::Bytes(bytes) => Ok(B64.encode(bytes)),
        Value::Tag(64, inner) => match inner.as_ref() {
            Value::Bytes(bytes) => Ok(B64.encode(bytes)),
            _ => Err(MajikSignatureError::serialization(format!("{field} must be a CBOR byte string"))),
        },
        _ => Err(MajikSignatureError::serialization(format!("{field} must be a CBOR byte string"))),
    }
}

fn cbor_required_u8(value: &Value, field: &str) -> R<u8> {
    match value {
        Value::Integer(integer) => u8::try_from(i128::from(*integer)).map_err(|_| {
            MajikSignatureError::serialization(format!("{field} must be an unsigned 8-bit integer"))
        }),
        _ => Err(MajikSignatureError::serialization(format!("{field} must be an unsigned 8-bit integer"))),
    }
}

fn cbor_optional_text(value: &Value, key: &str, field: &str) -> R<Option<String>> {
    cbor_map_get(value, key, field)?.map(|v| cbor_required_text(v, &format!("{field}.{key}"))).transpose()
}

fn cbor_hash_to_json(value: &Value, field: &str) -> R<MajikHashJSON> {
    let alg = cbor_map_get(value, "alg", field)?
        .ok_or_else(|| MajikSignatureError::serialization(format!("{field}.alg is required")))?;
    let hash = cbor_map_get(value, "hash", field)?
        .ok_or_else(|| MajikSignatureError::serialization(format!("{field}.hash is required")))?;
    let algorithm = cbor_required_text(alg, &format!("{field}.alg"))?;
    let bytes = match hash {
        Value::Bytes(bytes) => bytes.clone(),
        Value::Tag(64, inner) => match inner.as_ref() {
            Value::Bytes(bytes) => bytes.clone(),
            _ => {
                return Err(MajikSignatureError::serialization(format!("{field}.hash must be a byte string")))
            }
        },
        _ => return Err(MajikSignatureError::serialization(format!("{field}.hash must be a byte string"))),
    };
    let hash = MajikHash::from_bytes(&bytes, HashAlgorithmId::parse(&algorithm)?)?;
    Ok(hash.to_json())
}

pub(crate) fn signature_json_to_cbor_value(record: &MajikSignatureV2JSON, depth: usize) -> R<Value> {
    if depth > MAX_TSA_SIGNATURE_NESTING {
        return Err(MajikSignatureError::serialization(
            "V2 signature CBOR nesting exceeds the maximum depth",
        ));
    }
    let mut fields = vec![
        ("version", Value::Integer(2.into())),
        ("payloadVersion", Value::Integer(record.payload_version.into())),
        ("signerId", cbor_bytes(&record.signer_id, "signerId")?),
        (
            "keys",
            Value::Array(
                record
                    .keys
                    .iter()
                    .map(|entry| {
                        Ok(cbor_map(vec![
                            ("id", cbor_text(&entry.id)),
                            ("publicKey", cbor_bytes(&entry.public_key, "keys.publicKey")?),
                        ]))
                    })
                    .collect::<R<Vec<_>>>()?,
            ),
        ),
        ("contentHash", cbor_hash(&record.content_hash)?),
    ];
    if let Some(content_type) = record.content_type.as_deref() {
        fields.push(("contentType", cbor_text(content_type)));
    }
    fields.push(("timestamp", cbor_text(&record.timestamp)));
    fields.push((
        "signatures",
        Value::Array(
            record
                .signatures
                .iter()
                .map(|entry| {
                    Ok(cbor_map(vec![
                        ("alg", cbor_text(&entry.alg)),
                        ("signature", cbor_bytes(&entry.signature, "signatures.signature")?),
                    ]))
                })
                .collect::<R<Vec<_>>>()?,
        ),
    ));
    if let Some(hash) = record.allowlist_hash.as_ref() {
        fields.push(("allowlistHash", cbor_hash(hash)?));
    }
    if let Some(valid_until) = record.valid_until.as_deref() {
        fields.push(("validUntil", cbor_text(valid_until)));
    }
    if let Some(hash) = record.version_chain_hash.as_ref() {
        fields.push(("versionChainHash", cbor_hash(hash)?));
    }
    if let Some(hash) = record.session_context_hash.as_ref() {
        fields.push(("sessionContextHash", cbor_hash(hash)?));
    }
    if let Some(hash) = record.policy_hash.as_ref() {
        fields.push(("policyHash", cbor_hash(hash)?));
    }
    if let Some(timestamp) = record.tsa.as_deref() {
        let digest = cbor_hash(&timestamp.payload.digest.hash)?;
        let nested = signature_json_to_cbor_value(&timestamp.signature, depth + 1)?;
        let mut payload_fields = vec![("digest", digest)];
        if let Some(scope) = timestamp.payload.digest.scope {
            payload_fields.push((
                "scope",
                cbor_text(match scope {
                    TsaDigestScope::Content => "content",
                    TsaDigestScope::Signature => "signature",
                }),
            ));
        }
        payload_fields.extend([
            ("nonce", cbor_bytes(&timestamp.payload.nonce, "tsa.payload.nonce")?),
            ("timestamp", cbor_text(&timestamp.payload.timestamp)),
            (
                "tsa",
                cbor_map(vec![
                    ("id", cbor_text(&timestamp.payload.tsa.id)),
                    (
                        "signerFingerprint",
                        cbor_bytes(
                            &timestamp.payload.tsa.signer_fingerprint,
                            "tsa.payload.tsa.signerFingerprint",
                        )?,
                    ),
                ]),
            ),
        ]);
        fields.push((
            "tsa",
            cbor_map(vec![
                ("version", Value::Integer(2.into())),
                ("payloadVersion", Value::Integer(timestamp.payload_version.into())),
                ("id", cbor_text(&timestamp.id)),
                ("payload", cbor_map(payload_fields)),
                ("signature", nested),
            ]),
        ));
    }
    Ok(Value::Map(fields.into_iter().map(|(k, v)| (Value::Text(k.to_string()), v)).collect()))
}

pub(crate) fn signature_cbor_value_to_json(value: &Value, depth: usize) -> R<MajikSignatureV2JSON> {
    if depth > MAX_TSA_SIGNATURE_NESTING {
        return Err(MajikSignatureError::serialization(
            "V2 signature CBOR nesting exceeds the maximum depth",
        ));
    }
    let version = cbor_map_get(value, "version", "signature")?
        .ok_or_else(|| MajikSignatureError::serialization("signature.version is required"))?;
    if cbor_required_u8(version, "signature.version")? != 2 {
        return Err(MajikSignatureError::serialization("V2 CBOR signature version must be 2"));
    }
    let payload_version = cbor_required_u8(
        cbor_map_get(value, "payloadVersion", "signature")?
            .ok_or_else(|| MajikSignatureError::serialization("signature.payloadVersion is required"))?,
        "signature.payloadVersion",
    )?;
    let signer_id = cbor_required_bytes(
        cbor_map_get(value, "signerId", "signature")?
            .ok_or_else(|| MajikSignatureError::serialization("signature.signerId is required"))?,
        "signature.signerId",
    )?;
    let keys_value = cbor_map_get(value, "keys", "signature")?
        .ok_or_else(|| MajikSignatureError::serialization("signature.keys is required"))?;
    let Value::Array(key_values) = keys_value else {
        return Err(MajikSignatureError::serialization("signature.keys must be an array"));
    };
    if key_values.len() > MAX_SIGNATURE_ALGORITHMS_PER_RECORD {
        return Err(MajikSignatureError::serialization("signature.keys exceeds the maximum length"));
    }
    let mut keys = Vec::with_capacity(key_values.len());
    for (index, item) in key_values.iter().enumerate() {
        keys.push(SignerKeyEntry {
            id: cbor_required_text(
                cbor_map_get(item, "id", "signature.keys")?.ok_or_else(|| {
                    MajikSignatureError::serialization(format!("signature.keys[{index}].id is required"))
                })?,
                "signature.keys.id",
            )?,
            public_key: cbor_required_bytes(
                cbor_map_get(item, "publicKey", "signature.keys")?.ok_or_else(|| {
                    MajikSignatureError::serialization(format!(
                        "signature.keys[{index}].publicKey is required"
                    ))
                })?,
                "signature.keys.publicKey",
            )?,
        });
    }
    let sig_values = cbor_map_get(value, "signatures", "signature")?
        .ok_or_else(|| MajikSignatureError::serialization("signature.signatures is required"))?;
    let Value::Array(sig_values) = sig_values else {
        return Err(MajikSignatureError::serialization("signature.signatures must be an array"));
    };
    if sig_values.len() > MAX_SIGNATURE_ALGORITHMS_PER_RECORD {
        return Err(MajikSignatureError::serialization("signature.signatures exceeds the maximum length"));
    }
    let mut signatures = Vec::with_capacity(sig_values.len());
    for (index, item) in sig_values.iter().enumerate() {
        signatures.push(SignatureEntry {
            alg: cbor_required_text(
                cbor_map_get(item, "alg", "signature.signatures")?.ok_or_else(|| {
                    MajikSignatureError::serialization(format!(
                        "signature.signatures[{index}].alg is required"
                    ))
                })?,
                "signature.signatures.alg",
            )?,
            signature: cbor_required_bytes(
                cbor_map_get(item, "signature", "signature.signatures")?.ok_or_else(|| {
                    MajikSignatureError::serialization(format!(
                        "signature.signatures[{index}].signature is required"
                    ))
                })?,
                "signature.signatures.signature",
            )?,
        });
    }
    let tsa = if let Some(tsa_value) = cbor_map_get(value, "tsa", "signature")? {
        let payload = cbor_map_get(tsa_value, "payload", "tsa")?
            .ok_or_else(|| MajikSignatureError::serialization("tsa.payload is required"))?;
        let digest_value = cbor_map_get(payload, "digest", "tsa.payload")?
            .ok_or_else(|| MajikSignatureError::serialization("tsa.payload.digest is required"))?;
        let digest_hash = cbor_hash_to_json(digest_value, "tsa.payload.digest")?;
        let scope = match cbor_optional_text(payload, "scope", "tsa.payload")?.as_deref() {
            None => None,
            Some("content") => Some(TsaDigestScope::Content),
            Some("signature") => Some(TsaDigestScope::Signature),
            Some(_) => {
                return Err(MajikSignatureError::serialization(
                    "tsa.payload.scope must be content or signature",
                ))
            }
        };
        let nested = cbor_map_get(tsa_value, "signature", "tsa")?
            .ok_or_else(|| MajikSignatureError::serialization("tsa.signature is required"))?;
        let timestamp_json = signature_cbor_value_to_json(nested, depth + 1)?;
        Some(Box::new(MajikTimestampV2 {
            version: cbor_required_u8(
                cbor_map_get(tsa_value, "version", "tsa")?
                    .ok_or_else(|| MajikSignatureError::serialization("tsa.version is required"))?,
                "tsa.version",
            )?,
            payload_version: cbor_required_u8(
                cbor_map_get(tsa_value, "payloadVersion", "tsa")?
                    .ok_or_else(|| MajikSignatureError::serialization("tsa.payloadVersion is required"))?,
                "tsa.payloadVersion",
            )?,
            id: cbor_required_text(
                cbor_map_get(tsa_value, "id", "tsa")?
                    .ok_or_else(|| MajikSignatureError::serialization("tsa.id is required"))?,
                "tsa.id",
            )?,
            payload: MajikTsaPayloadV2 {
                digest: TsaDigestV2 { hash: digest_hash, scope },
                nonce: cbor_required_bytes(
                    cbor_map_get(payload, "nonce", "tsa.payload")?
                        .ok_or_else(|| MajikSignatureError::serialization("tsa.payload.nonce is required"))?,
                    "tsa.payload.nonce",
                )?,
                timestamp: cbor_required_text(
                    cbor_map_get(payload, "timestamp", "tsa.payload")?.ok_or_else(|| {
                        MajikSignatureError::serialization("tsa.payload.timestamp is required")
                    })?,
                    "tsa.payload.timestamp",
                )?,
                tsa: TsaIdentityV2 {
                    id: cbor_required_text(
                        cbor_map_get(
                            cbor_map_get(payload, "tsa", "tsa.payload")?.ok_or_else(|| {
                                MajikSignatureError::serialization("tsa.payload.tsa is required")
                            })?,
                            "id",
                            "tsa.payload.tsa",
                        )?
                        .ok_or_else(|| {
                            MajikSignatureError::serialization("tsa.payload.tsa.id is required")
                        })?,
                        "tsa.payload.tsa.id",
                    )?,
                    signer_fingerprint: cbor_required_bytes(
                        cbor_map_get(
                            cbor_map_get(payload, "tsa", "tsa.payload")?.ok_or_else(|| {
                                MajikSignatureError::serialization("tsa.payload.tsa is required")
                            })?,
                            "signerFingerprint",
                            "tsa.payload.tsa",
                        )?
                        .ok_or_else(|| {
                            MajikSignatureError::serialization(
                                "tsa.payload.tsa.signerFingerprint is required",
                            )
                        })?,
                        "tsa.payload.tsa.signerFingerprint",
                    )?,
                },
            },
            signature: Box::new(timestamp_json),
        }))
    } else {
        None
    };
    let get_hash = |key: &str| -> R<Option<MajikHashJSON>> {
        cbor_map_get(value, key, "signature")?
            .map(|v| cbor_hash_to_json(v, &format!("signature.{key}")))
            .transpose()
    };
    Ok(MajikSignatureV2JSON {
        version: 2,
        payload_version,
        signer_id,
        keys,
        content_hash: cbor_hash_to_json(
            cbor_map_get(value, "contentHash", "signature")?
                .ok_or_else(|| MajikSignatureError::serialization("signature.contentHash is required"))?,
            "signature.contentHash",
        )?,
        content_type: cbor_optional_text(value, "contentType", "signature")?,
        timestamp: cbor_required_text(
            cbor_map_get(value, "timestamp", "signature")?
                .ok_or_else(|| MajikSignatureError::serialization("signature.timestamp is required"))?,
            "signature.timestamp",
        )?,
        signatures,
        allowlist_hash: get_hash("allowlistHash")?,
        valid_until: cbor_optional_text(value, "validUntil", "signature")?,
        version_chain_hash: get_hash("versionChainHash")?,
        session_context_hash: get_hash("sessionContextHash")?,
        policy_hash: get_hash("policyHash")?,
        tsa,
    })
}

impl crate::core::implementations::VersionedSignatureRecordContract for MajikSignatureRecordV2 {
    fn protocol_version(&self) -> crate::core::implementations::ProtocolVersion {
        crate::core::implementations::ProtocolVersion::V2
    }
    fn signer_id(&self) -> &str {
        MajikSignatureRecordV2::signer_id(self)
    }
    fn algorithms(&self) -> Vec<String> {
        MajikSignatureRecordV2::algorithms(self)
    }
}
