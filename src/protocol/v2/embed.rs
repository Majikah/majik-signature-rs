//! V2-native file signing, detached evidence, embedding, and verification.
//!
//! This orchestrator reuses the shared format handlers and stores the V2 CBOR
//! envelope representation in files. V1 remains a separate compatibility path.

use std::collections::HashMap;

use jiff::Timestamp;
use majik_key::{KeyId, MajikKey};

use crate::core::embed::embedded_envelope_codec_v2::{
    parse_embedded_envelope_payload_v2, serialize_embedded_cbor_payload_v2, EmbeddedEnvelopePayloadV2,
};
use crate::core::embed::fallback::FallbackHandler;
use crate::core::embed::types::FormatHandler;
use crate::core::embed::utils::detect_mime_type;
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{bytes_to_base64, HashAlgorithmId, MajikHash};
use crate::core::signature::SignatureHandlerRegistry;
use crate::core::time::now_iso;
use crate::protocol::v1::embed::MajikSignatureEmbed as MajikSignatureEmbedV1;
use crate::protocol::v1::envelope::MajikSignatureEnvelope;
use crate::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use crate::protocol::v2::order::{verify_signature_order_v2, VerifySignatureOrderV2Options};
use crate::protocol::v2::signature::MajikSignatureRecordV2;
use crate::protocol::v2::types::{
    CanSignResultV2, ChainAnchorV2, EnvelopeAlgorithmRuleV2, EnvelopeInfoV2, EnvelopePolicyOptionsV2,
    EnvelopeSignerRuleV2, ExpectedSignerV2, FileChainVerificationV2, FileVersionV2, FileVersionV2Input,
    IntegrityResultV2, MultiSigEnvelopeV2JSON, PolicyIntegrityV2, RevisionCheckResultV2,
    RevisionCheckStatusV2, RevisionCommitmentResultV2, RevisionSetVerificationV2, SignOptionsV2,
    SignatoriesFilterV2, SignatoriesResultV2, SignatoryInfoV2, SignatureOrderResultV2, SignerKeyEntry,
    VerificationResultV2,
};

type R<T> = MajikSignatureResult<T>;

/// V2 envelope input. Binary values are complete MJKSIG containers.
#[derive(Debug, Clone)]
pub enum EnvelopeInputV2 {
    /// A validated logical V2 envelope JSON model.
    Json(Box<MultiSigEnvelopeV2JSON>),
    /// An already parsed V2 envelope value.
    Envelope(Box<MajikSignatureEnvelopeV2>),
    /// Complete serialized `.mjksig` container bytes.
    Mjksig(Vec<u8>),
}

/// Options for embedded and detached V2 file signing.
#[derive(Debug, Clone, Default)]
pub struct SignFileV2Options {
    /// Optional signature algorithm list. Omit to use the default Ed25519 + ML-DSA-87 profile.
    pub algorithms: Option<Vec<String>>,
    /// Hash algorithm for the file-content digest; defaults to SHA-256.
    pub hash_algorithm: Option<HashAlgorithmId>,
    /// Optional content-type metadata included in the signed record.
    pub content_type: Option<String>,
    /// Optional signing timestamp override.
    pub timestamp: Option<String>,
    /// Optional expiry timestamp to bind into the signature.
    pub valid_until: Option<String>,
    /// Optional SignRoom session-context digest to bind into the signature.
    pub session_context_hash: Option<MajikHash>,
    /// Existing envelope to extend when adding another signer.
    pub existing_envelope: Option<EnvelopeInputV2>,
    /// Optional revision entry for a document modified during this signing step.
    pub file_version: Option<FileVersionV2Input>,
    /// Optional human-readable description for the signing/revision step.
    pub message: Option<String>,
    /// Optional MIME type used to select the file-format handler.
    pub mime_type: Option<String>,
    /// Force the generic trailing-block handler instead of format-specific embedding.
    pub force_fallback: bool,
    /// Optional signer and algorithm policy to establish for the envelope.
    pub policy: Option<EnvelopePolicyOptionsV2>,
    /// Optional trusted signer descriptors used to establish an allowlist.
    pub expected_signers: Option<Vec<ExpectedSignerV2>>,
}

/// Trust and format options for V2 file verification.
#[derive(Debug, Clone, Default)]
pub struct VerifyFileV2Options {
    /// Trusted signer public-key sets supplied independently by the caller.
    pub expected_signers: Option<Vec<ExpectedSignerV2>>,
    /// Allow public keys carried in the envelope as verification inputs. Keep disabled when signer identity must be independently trusted.
    pub allow_embedded_signers: bool,
    /// Optional verification-time override for deterministic expiry checks.
    pub now: Option<Timestamp>,
    /// Optional MIME type used to select the file-format handler.
    pub mime_type: Option<String>,
    /// Force the generic trailing-block handler during extraction.
    pub force_fallback: bool,
}

/// Source of the public keys used for one file-signature result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationKeySourceV2 {
    /// Public keys were supplied through the caller's verification options.
    Caller,
    /// Public keys were read from the envelope; this does not independently establish identity.
    Embedded,
}

/// A V2 signature verification result annotated with file and trust-source metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSignatureVerificationV2 {
    /// Cryptographic result for this signer record.
    pub verification: VerificationResultV2,
    /// Indicates whether verification keys came from the caller or from the embedded record.
    pub key_source: VerificationKeySourceV2,
    /// Name of the format handler used to read the file.
    pub handler: String,
    /// True when this older record is verified by signed commitment rather than current file bytes.
    pub commitment_only: bool,
    /// Revision sequence number associated with this signature, when revision-aware.
    pub revision_version: Option<u64>,
}

/// Aggregate file verification and envelope-integrity result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileVerificationV2 {
    /// Whether all required signature and envelope-integrity checks passed.
    pub valid: bool,
    /// Whether the envelope contains an ordered file-revision chain.
    pub revision_aware: bool,
    /// Whether the supplied file bytes match and verify as the latest revision.
    pub file_content_valid: bool,
    /// Per-signer cryptographic verification results and key-source metadata.
    pub results: Vec<FileSignatureVerificationV2>,
    /// Parsed V2 envelope, when the file contains one.
    pub envelope: Option<MultiSigEnvelopeV2JSON>,
    /// Name of the format handler used to read the file.
    pub handler: String,
    /// MIME type resolved for the file.
    pub mime_type: String,
    /// Integrity result for the envelope signer/algorithm policy.
    pub policy_integrity: PolicyIntegrityV2,
    /// Integrity result for the file-revision chain.
    pub version_chain_integrity: IntegrityResultV2,
    /// Integrity result for the envelope seal.
    pub seal_integrity: IntegrityResultV2,
    /// Explanation for a failed or incomplete file verification.
    pub reason: Option<String>,
}

/// Options for V2 chronological signing-order verification.
#[derive(Debug, Clone, Default)]
pub struct VerifyFileOrderV2Options {
    /// Standard V2 file trust, expiry, and format options.
    pub verification: VerifyFileV2Options,
    /// Fail if unexpected signer records are present.
    pub strict: bool,
    /// TSA public keys independently trusted for signing-order timestamps.
    pub trusted_tsa_signers: Option<Vec<ExpectedSignerV2>>,
}

/// Options for archive-assisted V2 revision verification.
#[derive(Debug, Clone, Default)]
pub struct VerifyFileRevisionsV2Options {
    /// Standard V2 file trust, expiry, and format options.
    pub verification: VerifyFileV2Options,
}

/// Result of signing and embedding a V2 envelope in a file.
#[derive(Debug, Clone)]
pub struct SignFileV2Result {
    /// File bytes after the V2 envelope has been embedded.
    pub blob: Vec<u8>,
    /// Logical envelope written into the file.
    pub envelope: MultiSigEnvelopeV2JSON,
    /// The new signer record created by this operation.
    pub signature: MajikSignatureRecordV2,
    /// Name of the format handler used to embed the envelope.
    pub handler: String,
    /// MIME type resolved for the file.
    pub mime_type: String,
}

/// Result of creating a V2 signature while leaving the evidence detached.
#[derive(Debug, Clone)]
pub struct SignFileDetachedV2Result {
    /// Clean file bytes without an embedded signature envelope.
    pub blob: Vec<u8>,
    /// Logical envelope returned separately from the clean file bytes.
    pub envelope: MultiSigEnvelopeV2JSON,
    /// The new signer record created by this operation.
    pub signature: MajikSignatureRecordV2,
    /// Serialized detached `.mjksig` container for storage or transport.
    pub mjksig: Vec<u8>,
    /// Name of the format handler used to prepare the file.
    pub handler: String,
    /// MIME type resolved for the file.
    pub mime_type: String,
}

enum HandlerRef {
    Registry(&'static dyn FormatHandler),
    Fallback(FallbackHandler),
}

impl HandlerRef {
    fn get(&self) -> &dyn FormatHandler {
        match self {
            Self::Registry(handler) => *handler,
            Self::Fallback(handler) => handler,
        }
    }
}

fn resolve_handler(bytes: &[u8], mime_type: Option<&str>, force_fallback: bool) -> HandlerRef {
    if force_fallback {
        return HandlerRef::Fallback(FallbackHandler);
    }
    HandlerRef::Registry(MajikSignatureEmbedV1::registry().resolve(bytes, mime_type))
}

fn parse_embedded_v2(payload: &str) -> R<MajikSignatureEnvelopeV2> {
    match parse_embedded_envelope_payload_v2(payload)? {
        EmbeddedEnvelopePayloadV2::Json { logical_version: 2, value } => {
            let json: MultiSigEnvelopeV2JSON = serde_json::from_value(value).map_err(|error| {
                MajikSignatureError::serialization_with_cause("Embedded V2 envelope JSON is malformed", error)
            })?;
            MajikSignatureEnvelopeV2::from_json(json)
        }
        EmbeddedEnvelopePayloadV2::Json { logical_version: 1, value } => {
            let legacy = MajikSignatureEnvelope::from_json_value(value)?;
            MajikSignatureEnvelopeV2::from_legacy_json(&legacy.to_json())
        }
        EmbeddedEnvelopePayloadV2::Cbor { logical_version: 2, bytes, .. } => {
            MajikSignatureEnvelopeV2::from_cbor(&bytes)
        }
        EmbeddedEnvelopePayloadV2::Cbor { logical_version: 1, value, .. } => {
            let legacy = crate::core::cbor::envelope_from_cbor(&value).map_err(|error| {
                MajikSignatureError::serialization_with_cause(
                    "Embedded legacy V1 CBOR envelope is malformed",
                    error,
                )
            })?;
            MajikSignatureEnvelopeV2::from_legacy_json(&legacy)
        }
        _ => Err(MajikSignatureError::validation(
            "Unsupported embedded envelope protocol version",
            Some("version"),
        )),
    }
}

fn serialize_embedded_v2(envelope: &MajikSignatureEnvelopeV2) -> R<String> {
    serialize_embedded_cbor_payload_v2(&envelope.to_cbor()?)
}

fn read_envelope(handler: &dyn FormatHandler, bytes: &[u8]) -> R<MajikSignatureEnvelopeV2> {
    match handler.extract(bytes)? {
        Some(payload) if !payload.is_empty() => parse_embedded_v2(&payload),
        _ => Ok(MajikSignatureEnvelopeV2::empty()),
    }
}

fn resolve_envelope(input: &EnvelopeInputV2) -> R<MajikSignatureEnvelopeV2> {
    match input {
        EnvelopeInputV2::Json(json) => MajikSignatureEnvelopeV2::from_json((**json).clone()),
        EnvelopeInputV2::Envelope(envelope) => Ok((**envelope).clone()),
        EnvelopeInputV2::Mjksig(bytes) => MajikSignatureEnvelopeV2::from_mjksig(bytes),
    }
}

fn selected_algorithms(options: &SignFileV2Options) -> R<Vec<String>> {
    let ids = options.algorithms.clone().unwrap_or_else(|| {
        crate::core::signature::DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| id.to_string()).collect()
    });
    SignatureHandlerRegistry::resolve(&ids)
}

fn expected_signer_for_key(key: &MajikKey, algorithms: &[String]) -> R<ExpectedSignerV2> {
    MajikSignatureEmbedV2::expected_signer_from_key(key, algorithms)
}

fn assert_policy_allows(
    envelope: &MajikSignatureEnvelopeV2,
    signer_id: &str,
    signer_keys: &[SignerKeyEntry],
    algorithms: &[String],
) -> R<()> {
    let json = envelope.to_json();
    let Some(policy) = json.policy else { return Ok(()) };

    match &policy.signers {
        EnvelopeSignerRuleV2::Open => {}
        EnvelopeSignerRuleV2::Allowlist { allowed_signers } => {
            let expected =
                allowed_signers.iter().find(|entry| entry.signer_id == signer_id).ok_or_else(|| {
                    MajikSignatureError::validation(
                        "Signer is not present in envelope.policy.signers.allowedSigners",
                        Some("policy.signers"),
                    )
                })?;
            let mut expected_keys = expected.keys.clone();
            let mut actual_keys = signer_keys.to_vec();
            expected_keys.sort_by(|left, right| left.id.cmp(&right.id));
            actual_keys.sort_by(|left, right| left.id.cmp(&right.id));
            if expected_keys != actual_keys {
                return Err(MajikSignatureError::validation(
                    "Signer public keys do not match envelope.policy.signers.allowedSigners",
                    Some("policy.signers"),
                ));
            }
        }
    }

    match &policy.algorithms {
        EnvelopeAlgorithmRuleV2::Open => {}
        EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms } => {
            if algorithms.iter().any(|id| !allowed_algorithms.contains(id)) {
                return Err(MajikSignatureError::validation(
                    "Signer selected an algorithm outside policy.algorithms.allowedAlgorithms",
                    Some("policy.algorithms"),
                ));
            }
        }
        EnvelopeAlgorithmRuleV2::Issuer => {
            if let Some(issuer) =
                json.signatures.iter().find(|record| record.signer_id == policy.issuer_signer_id)
            {
                let mut expected =
                    issuer.signatures.iter().map(|entry| entry.alg.clone()).collect::<Vec<_>>();
                let mut actual = algorithms.to_vec();
                expected.sort();
                actual.sort();
                if expected != actual {
                    return Err(MajikSignatureError::validation(
                        "Signer algorithms must match the policy issuer algorithm set",
                        Some("policy.algorithms"),
                    ));
                }
            } else if signer_id != policy.issuer_signer_id {
                return Err(MajikSignatureError::validation(
                    "The envelope policy issuer must sign first",
                    Some("policy.issuerSignerId"),
                ));
            }
        }
    }
    Ok(())
}

fn build_version_entry(
    envelope: &MajikSignatureEnvelopeV2,
    content_hash: &MajikHash,
    timestamp: &str,
    key: &MajikKey,
    supplied: Option<&FileVersionV2Input>,
    message: Option<&str>,
) -> R<FileVersionV2Input> {
    let versions = envelope.to_json().file_versions.unwrap_or_default();
    let expected_version = versions.last().map(|entry| entry.version + 1).unwrap_or(1);
    let expected_previous_hash = versions
        .last()
        .map(|entry| MajikSignatureEnvelopeV2::hash_file_version_entry(entry, Some(content_hash.alg())))
        .transpose()?
        .map(|hash| hash.to_json());
    if let Some(input) = supplied {
        let fingerprint = key.fingerprint().to_string();
        let supplied_hash = MajikHash::from_json(&input.content_hash)?;
        let supplied_previous = input.previous_version_hash.as_ref().map(MajikHash::from_json).transpose()?;
        let expected_previous = expected_previous_hash.as_ref().map(MajikHash::from_json).transpose()?;
        if input.version != expected_version
            || input.timestamp != timestamp
            || input.created_by.as_deref() != Some(fingerprint.as_str())
            || !supplied_hash.equals(content_hash)
            || match (expected_previous.as_ref(), supplied_previous.as_ref()) {
                (Some(expected), Some(actual)) => !expected.equals(actual),
                (None, None) => false,
                _ => true,
            }
        {
            return Err(MajikSignatureError::validation(
                "The supplied FileVersion must be the next revision, created by the signing key, and match the file content and previous revision",
                Some("fileVersion"),
            ));
        }
        return Ok(FileVersionV2Input {
            version: expected_version,
            timestamp: timestamp.to_string(),
            content_hash: content_hash.to_json(),
            previous_version_hash: expected_previous_hash,
            created_by: Some(key.fingerprint().to_string()),
            message: input.message.clone(),
        });
    }
    Ok(FileVersionV2Input {
        version: expected_version,
        timestamp: timestamp.to_string(),
        content_hash: content_hash.to_json(),
        previous_version_hash: expected_previous_hash,
        created_by: Some(key.fingerprint().to_string()),
        message: message.map(str::to_string),
    })
}

fn integrity_ok() -> IntegrityResultV2 {
    IntegrityResultV2 { valid: true, reason: None }
}

/// V2 signing helpers for raw content, embedded files, and detached sidecars.
pub struct MajikSignatureEmbedV2;

impl MajikSignatureEmbedV2 {
    /// Return exact unsigned file bytes plus resolved format metadata.
    ///
    /// Batch verification uses the same stripped bytes as V2 detached signing.
    pub(crate) fn get_unsigned_file_bytes(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<(Vec<u8>, String, String)> {
        let mime_type = detect_mime_type(file, mime_type);
        let handler = resolve_handler(file, Some(&mime_type), force_fallback);
        let handler_name = handler.get().name().to_string();
        let original = handler.get().strip(file)?;
        Ok((original, handler_name, mime_type))
    }

    /// Derive a V2 trusted-signer descriptor from a caller-held Majik Key.
    ///
    /// This only extracts public material; it does not establish trust.
    pub fn expected_signer_from_key(
        key: &MajikKey,
        algorithms: &[String],
    ) -> MajikSignatureResult<ExpectedSignerV2> {
        let mut keys = Vec::with_capacity(algorithms.len());
        for algorithm in algorithms {
            let info = SignatureHandlerRegistry::require(algorithm)?;
            let key_id = KeyId::parse(algorithm).ok_or_else(|| {
                MajikSignatureError::validation(
                    format!("No Majik Key identifier is registered for {algorithm}"),
                    Some("alg"),
                )
            })?;
            let public_key = key.get_public_key(key_id).map_err(|error| {
                MajikSignatureError::key_with_cause(
                    format!("Failed to read public key for {algorithm}"),
                    error,
                )
            })?;
            if public_key.len() != info.public_key_bytes {
                return Err(MajikSignatureError::key(format!(
                    "Public key for {algorithm} must contain exactly {} bytes",
                    info.public_key_bytes
                )));
            }
            keys.push(SignerKeyEntry { id: algorithm.clone(), public_key: bytes_to_base64(&public_key) });
        }
        keys.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(ExpectedSignerV2 { signer_id: key.fingerprint().to_string(), keys })
    }

    /// Sign exact content bytes and return a detached algorithm-tagged V2 record.
    pub fn sign_detached(
        content: &[u8],
        key: &MajikKey,
        options: Option<&SignOptionsV2>,
    ) -> MajikSignatureResult<MajikSignatureRecordV2> {
        MajikSignatureRecordV2::sign(content, key, options)
    }

    /// Verify a detached V2 record against independently supplied trusted keys.
    pub fn verify_detached(
        content: &[u8],
        signature: &MajikSignatureRecordV2,
        expected_signer: &ExpectedSignerV2,
        now: Option<Timestamp>,
    ) -> MajikSignatureResult<VerificationResultV2> {
        signature.verify(content, expected_signer, now)
    }

    /// Sign a file and embed a versioned V2 CBOR envelope in its native format.
    pub fn sign_file(
        file: &[u8],
        key: &MajikKey,
        options: Option<&SignFileV2Options>,
    ) -> R<SignFileV2Result> {
        let defaults = SignFileV2Options::default();
        let options = options.unwrap_or(&defaults);
        let mime_type = options.mime_type.clone().unwrap_or_else(|| detect_mime_type(file, None));
        let handler = resolve_handler(file, Some(&mime_type), options.force_fallback);
        let original_envelope = match options.existing_envelope.as_ref() {
            Some(input) => resolve_envelope(input)?,
            None => read_envelope(handler.get(), file)?,
        };
        if original_envelope.is_sealed() {
            return Err(MajikSignatureError::validation(
                "Cannot sign a sealed V2 envelope",
                Some("envelope"),
            ));
        }
        let original = handler.get().strip(file)?;
        let algorithms = selected_algorithms(options)?;
        if options.policy.is_some()
            && options.expected_signers.as_ref().is_some_and(|entries| !entries.is_empty())
        {
            return Err(MajikSignatureError::validation(
                "Use policy.signers instead of combining policy and expectedSigners",
                Some("policy"),
            ));
        }

        let mut envelope = original_envelope;
        if envelope.signatures().is_empty() && envelope.to_json().policy.is_none() {
            let policy = options.policy.clone().unwrap_or_else(|| EnvelopePolicyOptionsV2 {
                signers: options
                    .expected_signers
                    .as_ref()
                    .filter(|entries| !entries.is_empty())
                    .map(|entries| EnvelopeSignerRuleV2::Allowlist { allowed_signers: entries.clone() })
                    .unwrap_or(EnvelopeSignerRuleV2::Open),
                algorithms: EnvelopeAlgorithmRuleV2::Issuer,
            });
            envelope = envelope.with_policy(policy, key.fingerprint())?;
        } else if options.policy.is_some()
            || options.expected_signers.as_ref().is_some_and(|entries| !entries.is_empty())
        {
            return Err(MajikSignatureError::validation(
                "Only the first signer may establish an envelope policy",
                Some("policy"),
            ));
        }

        let expected = expected_signer_for_key(key, &algorithms)?;
        assert_policy_allows(&envelope, &expected.signer_id, &expected.keys, &algorithms)?;
        let hash_algorithm = options.hash_algorithm.unwrap_or(HashAlgorithmId::Sha256);
        let policy_hash = {
            let json = envelope.to_json();
            match json.policy.as_ref() {
                Some(policy) if policy.version == 1 && json.signatures.is_empty() => {
                    Some(MajikSignatureEnvelopeV2::hash_policy(policy, &algorithms, Some(hash_algorithm))?)
                }
                _ => None,
            }
        };

        let content_hash = MajikHash::digest(&original, hash_algorithm);
        let timestamp = options
            .file_version
            .as_ref()
            .map(|version| version.timestamp.clone())
            .or_else(|| options.timestamp.clone())
            .unwrap_or_else(now_iso);
        let allowlist_hash = {
            let json = envelope.to_json();
            json.policy
                .as_ref()
                .and_then(|policy| {
                    if policy.version == 0 && policy.issuer_signer_id == expected.signer_id {
                        if let EnvelopeSignerRuleV2::Allowlist { allowed_signers } = &policy.signers {
                            Some(allowed_signers.clone())
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                })
                .map(|allowlist| MajikSignatureEnvelopeV2::hash_allowlist(&allowlist, Some(hash_algorithm)))
                .transpose()?
        };

        let version_entry = build_version_entry(
            &envelope,
            &content_hash,
            &timestamp,
            key,
            options.file_version.as_ref(),
            options.message.as_deref(),
        )?;
        let mut chain = envelope.to_json().file_versions.unwrap_or_default();
        chain.push(FileVersionV2 {
            hash_version: 2,
            version: version_entry.version,
            timestamp: version_entry.timestamp.clone(),
            content_hash: version_entry.content_hash.clone(),
            previous_version_hash: version_entry.previous_version_hash.clone(),
            created_by: version_entry.created_by.clone(),
            message: version_entry.message.clone(),
        });
        let version_chain_hash =
            MajikSignatureEnvelopeV2::hash_file_version_chain(&chain, Some(hash_algorithm))?;

        let sign_options = SignOptionsV2 {
            algorithms: Some(algorithms),
            hash_algorithm: Some(hash_algorithm),
            content_type: options.content_type.clone().or_else(|| Some(mime_type.clone())),
            timestamp: Some(timestamp),
            valid_until: options.valid_until.clone(),
            allowlist_hash,
            version_chain_hash: Some(version_chain_hash),
            session_context_hash: options.session_context_hash.clone(),
            policy_hash,
        };
        let signature = MajikSignatureRecordV2::sign(&original, key, Some(&sign_options))?;
        envelope = envelope.with_file_version(version_entry)?.with_signature(&signature)?;
        let embedded = serialize_embedded_v2(&envelope)?;
        let signed = handler.get().embed(&original, &embedded)?;
        Ok(SignFileV2Result {
            blob: signed,
            envelope: envelope.to_json(),
            signature,
            handler: handler.get().name().to_string(),
            mime_type,
        })
    }

    /// Sign a file while returning the cleaned file and a detached MJKSIG V2 sidecar.
    pub fn sign_file_detached(
        file: &[u8],
        key: &MajikKey,
        options: Option<&SignFileV2Options>,
    ) -> R<SignFileDetachedV2Result> {
        let defaults = SignFileV2Options::default();
        let options = options.unwrap_or(&defaults);
        let mime_type = options.mime_type.clone().unwrap_or_else(|| detect_mime_type(file, None));
        let handler = resolve_handler(file, Some(&mime_type), options.force_fallback);
        let original_envelope = match options.existing_envelope.as_ref() {
            Some(input) => resolve_envelope(input)?,
            None => read_envelope(handler.get(), file)?,
        };
        if original_envelope.is_sealed() {
            return Err(MajikSignatureError::validation(
                "Cannot sign a sealed V2 envelope",
                Some("envelope"),
            ));
        }
        let original = handler.get().strip(file)?;
        let algorithms = selected_algorithms(options)?;
        if options.policy.is_some()
            && options.expected_signers.as_ref().is_some_and(|entries| !entries.is_empty())
        {
            return Err(MajikSignatureError::validation(
                "Use policy.signers instead of combining policy and expectedSigners",
                Some("policy"),
            ));
        }
        let mut envelope = original_envelope;
        if envelope.signatures().is_empty() && envelope.to_json().policy.is_none() {
            let policy = options.policy.clone().unwrap_or_else(|| EnvelopePolicyOptionsV2 {
                signers: options
                    .expected_signers
                    .as_ref()
                    .filter(|entries| !entries.is_empty())
                    .map(|entries| EnvelopeSignerRuleV2::Allowlist { allowed_signers: entries.clone() })
                    .unwrap_or(EnvelopeSignerRuleV2::Open),
                algorithms: EnvelopeAlgorithmRuleV2::Issuer,
            });
            envelope = envelope.with_policy(policy, key.fingerprint())?;
        } else if options.policy.is_some()
            || options.expected_signers.as_ref().is_some_and(|entries| !entries.is_empty())
        {
            return Err(MajikSignatureError::validation(
                "Only the first signer may establish an envelope policy",
                Some("policy"),
            ));
        }

        let expected = expected_signer_for_key(key, &algorithms)?;
        assert_policy_allows(&envelope, &expected.signer_id, &expected.keys, &algorithms)?;
        let hash_algorithm = options.hash_algorithm.unwrap_or(HashAlgorithmId::Sha256);
        let policy_hash = {
            let json = envelope.to_json();
            match json.policy.as_ref() {
                Some(policy) if policy.version == 1 && json.signatures.is_empty() => {
                    Some(MajikSignatureEnvelopeV2::hash_policy(policy, &algorithms, Some(hash_algorithm))?)
                }
                _ => None,
            }
        };
        let content_hash = MajikHash::digest(&original, hash_algorithm);
        let timestamp = options
            .file_version
            .as_ref()
            .map(|version| version.timestamp.clone())
            .or_else(|| options.timestamp.clone())
            .unwrap_or_else(now_iso);
        let allowlist_hash = {
            let json = envelope.to_json();
            json.policy
                .as_ref()
                .and_then(|policy| {
                    if policy.version == 0 && policy.issuer_signer_id == expected.signer_id {
                        if let EnvelopeSignerRuleV2::Allowlist { allowed_signers } = &policy.signers {
                            Some(allowed_signers.clone())
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                })
                .map(|allowlist| MajikSignatureEnvelopeV2::hash_allowlist(&allowlist, Some(hash_algorithm)))
                .transpose()?
        };
        let version_entry = build_version_entry(
            &envelope,
            &content_hash,
            &timestamp,
            key,
            options.file_version.as_ref(),
            options.message.as_deref(),
        )?;
        let mut chain = envelope.to_json().file_versions.unwrap_or_default();
        chain.push(FileVersionV2 {
            hash_version: 2,
            version: version_entry.version,
            timestamp: version_entry.timestamp.clone(),
            content_hash: version_entry.content_hash.clone(),
            previous_version_hash: version_entry.previous_version_hash.clone(),
            created_by: version_entry.created_by.clone(),
            message: version_entry.message.clone(),
        });
        let version_chain_hash =
            MajikSignatureEnvelopeV2::hash_file_version_chain(&chain, Some(hash_algorithm))?;
        let sign_options = SignOptionsV2 {
            algorithms: Some(algorithms),
            hash_algorithm: Some(hash_algorithm),
            content_type: options.content_type.clone().or_else(|| Some(mime_type.clone())),
            timestamp: Some(timestamp),
            valid_until: options.valid_until.clone(),
            allowlist_hash,
            version_chain_hash: Some(version_chain_hash),
            session_context_hash: options.session_context_hash.clone(),
            policy_hash,
        };
        let signature = MajikSignatureRecordV2::sign(&original, key, Some(&sign_options))?;
        envelope = envelope.with_file_version(version_entry)?.with_signature(&signature)?;
        let mjksig = envelope.to_mjksig_bytes()?;
        Ok(SignFileDetachedV2Result {
            blob: original,
            envelope: envelope.to_json(),
            signature,
            mjksig,
            handler: handler.get().name().to_string(),
            mime_type,
        })
    }

    /// Extract a V2 envelope from a file, migrating a legacy embedded V1 envelope on read.
    pub fn extract_envelope(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Option<(MultiSigEnvelopeV2JSON, String, String)>> {
        let mime_type = detect_mime_type(file, mime_type);
        let handler = resolve_handler(file, Some(&mime_type), force_fallback);
        let name = handler.get().name().to_string();
        let Some(raw) = handler.get().extract(file)?.filter(|payload| !payload.is_empty()) else {
            return Ok(None);
        };
        let envelope = parse_embedded_v2(&raw)?;
        Ok(Some((envelope.to_json(), name, mime_type)))
    }

    /// Verify an embedded V2 file using a MajikKey as an independent trust source.
    pub fn verify_file_with_key(
        file: &[u8],
        key: &MajikKey,
        options: Option<&VerifyFileV2Options>,
    ) -> R<FileVerificationV2> {
        let mut options = options.cloned().unwrap_or_default();
        let mime_type = detect_mime_type(file, options.mime_type.as_deref());
        let handler = resolve_handler(file, Some(&mime_type), options.force_fallback);
        let envelope = read_envelope(handler.get(), file)?;
        let signer_id = key.fingerprint().to_string();
        let algorithms =
            envelope.find_signature(&signer_id).map(|record| record.algorithms()).unwrap_or_else(|| {
                crate::core::signature::DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| id.to_string()).collect()
            });
        let trusted = Self::expected_signer_from_key(key, &algorithms)?;
        let signers = options.expected_signers.get_or_insert_with(Vec::new);
        if !signers.iter().any(|entry| entry.signer_id == trusted.signer_id) {
            signers.push(trusted);
        }
        Self::verify_file(file, Some(&options))
    }

    /// Verify detached V2 file evidence using a MajikKey as an independent trust source.
    pub fn verify_file_detached_with_key(
        file: &[u8],
        envelope_input: &EnvelopeInputV2,
        key: &MajikKey,
        options: Option<&VerifyFileV2Options>,
    ) -> R<FileVerificationV2> {
        let mut options = options.cloned().unwrap_or_default();
        let envelope = resolve_envelope(envelope_input)?;
        let signer_id = key.fingerprint().to_string();
        let algorithms =
            envelope.find_signature(&signer_id).map(|record| record.algorithms()).unwrap_or_else(|| {
                crate::core::signature::DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| id.to_string()).collect()
            });
        let trusted = Self::expected_signer_from_key(key, &algorithms)?;
        let signers = options.expected_signers.get_or_insert_with(Vec::new);
        if !signers.iter().any(|entry| entry.signer_id == trusted.signer_id) {
            signers.push(trusted);
        }
        Self::verify_file_detached(file, envelope_input, Some(&options))
    }

    fn read_envelope_optional(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Option<MajikSignatureEnvelopeV2>> {
        let mime_type = detect_mime_type(file, mime_type);
        let handler = resolve_handler(file, Some(&mime_type), force_fallback);
        match handler.get().extract(file)?.filter(|payload| !payload.is_empty()) {
            Some(payload) => parse_embedded_v2(&payload).map(Some),
            None => Ok(None),
        }
    }

    /// Read the algorithm-indexed signer allowlist without verifying its members.
    pub fn get_allowlist(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Option<Vec<ExpectedSignerV2>>> {
        Ok(Self::read_envelope_optional(file, mime_type, force_fallback)?
            .and_then(|envelope| envelope.allowlist().map(|entries| entries.to_vec())))
    }

    /// Read all/signed/pending signer state from an embedded envelope.
    pub fn get_signatories(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
        filter: Option<SignatoriesFilterV2>,
    ) -> R<Option<SignatoriesResultV2>> {
        Ok(Self::read_envelope_optional(file, mime_type, force_fallback)?
            .and_then(|envelope| envelope.get_signatories(filter)))
    }

    /// V1-compatible helper returning the signatory-state breakdown.
    pub fn get_signed_signatories(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Option<SignatoriesResultV2>> {
        Self::get_signatories(file, mime_type, force_fallback, Some(SignatoriesFilterV2::Signed))
    }

    /// Return expected signers that have not yet signed, alongside the complete breakdown.
    pub fn get_pending_signatories(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Option<SignatoriesResultV2>> {
        Self::get_signatories(file, mime_type, force_fallback, Some(SignatoriesFilterV2::Pending))
    }

    /// Return the complete V2 signatory-state breakdown.
    pub fn get_all_signatories(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Option<SignatoriesResultV2>> {
        Self::get_signatories(file, mime_type, force_fallback, Some(SignatoriesFilterV2::All))
    }

    /// Resolve the envelope issuer or first signer without asserting trust.
    pub fn get_issuer(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Option<SignatoryInfoV2>> {
        Ok(Self::read_envelope_optional(file, mime_type, force_fallback)?
            .and_then(|envelope| envelope.resolve_issuer()))
    }

    /// Return a complete envelope-state and integrity snapshot.
    pub fn get_envelope_info(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Option<EnvelopeInfoV2>> {
        Ok(Self::read_envelope_optional(file, mime_type, force_fallback)?
            .map(|envelope| envelope.get_envelope_info()))
    }

    /// Structural multi-signature indicator.
    pub fn is_multi_sig(file: &[u8], mime_type: Option<&str>, force_fallback: bool) -> R<bool> {
        Ok(Self::read_envelope_optional(file, mime_type, force_fallback)?
            .is_some_and(|envelope| envelope.is_multi_sig()))
    }

    /// Preflight policy and seal admission for a prospective signer.
    pub fn can_sign(
        file: &[u8],
        signer: &ExpectedSignerV2,
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<CanSignResultV2> {
        Ok(match Self::read_envelope_optional(file, mime_type, force_fallback)? {
            Some(envelope) => envelope.can_sign(signer),
            None => CanSignResultV2 { permitted: true, reason: None },
        })
    }

    /// Whether an embedded envelope is present. This is structural, not cryptographic verification.
    pub fn has_signature(file: &[u8], mime_type: Option<&str>, force_fallback: bool) -> R<bool> {
        Ok(Self::read_envelope_optional(file, mime_type, force_fallback)?.is_some())
    }

    /// V1-compatible alias for structural envelope presence.
    pub fn is_signed(file: &[u8], mime_type: Option<&str>, force_fallback: bool) -> R<bool> {
        Self::has_signature(file, mime_type, force_fallback)
    }

    /// Return stored seal metadata without treating it as a verification result.
    pub fn get_seal_info(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Option<crate::protocol::v2::types::SealInfoV2>> {
        Ok(Self::read_envelope_optional(file, mime_type, force_fallback)?
            .and_then(|envelope| envelope.get_seal_info()))
    }

    /// Verify the envelope seal; a missing envelope or seal fails closed.
    pub fn verify_seal(file: &[u8], mime_type: Option<&str>, force_fallback: bool) -> R<IntegrityResultV2> {
        Ok(match Self::read_envelope_optional(file, mime_type, force_fallback)? {
            Some(envelope) if envelope.is_sealed() => envelope.verify_seal(),
            _ => IntegrityResultV2 { valid: false, reason: Some("No embedded V2 seal was found".into()) },
        })
    }

    /// Structural seal-presence indicator.
    pub fn is_sealed(file: &[u8], mime_type: Option<&str>, force_fallback: bool) -> R<bool> {
        Ok(Self::read_envelope_optional(file, mime_type, force_fallback)?
            .is_some_and(|envelope| envelope.is_sealed()))
    }

    /// Check whether the current sealed envelope can accept chain-anchor metadata.
    pub fn can_anchor(file: &[u8], mime_type: Option<&str>, force_fallback: bool) -> R<CanSignResultV2> {
        Ok(match Self::read_envelope_optional(file, mime_type, force_fallback)? {
            Some(envelope) => envelope.can_anchor(),
            None => CanSignResultV2 {
                permitted: false,
                reason: Some("Cannot anchor a file without an embedded V2 envelope".into()),
            },
        })
    }

    /// Attach an already-confirmed external anchor; this method does not submit a transaction.
    pub fn register_chain_anchor(
        file: &[u8],
        anchor: ChainAnchorV2,
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<(Vec<u8>, String, String)> {
        let mime_type = detect_mime_type(file, mime_type);
        let handler = resolve_handler(file, Some(&mime_type), force_fallback);
        let envelope = read_envelope(handler.get(), file)?;
        if !envelope.can_anchor().permitted {
            return Err(MajikSignatureError::validation(
                envelope
                    .can_anchor()
                    .reason
                    .unwrap_or_else(|| "Envelope cannot accept a chain anchor".into()),
                Some("chainAnchors"),
            ));
        }
        let next = envelope.with_chain_anchor(anchor)?;
        let original = handler.get().strip(file)?;
        let embedded = handler.get().embed(&original, &serialize_embedded_v2(&next)?)?;
        Ok((embedded, handler.get().name().to_string(), mime_type))
    }

    /// Return stored chain-anchor records without querying external networks.
    pub fn get_chain_anchors(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Vec<ChainAnchorV2>> {
        Ok(Self::read_envelope_optional(file, mime_type, force_fallback)?
            .map(|envelope| envelope.chain_anchors().to_vec())
            .unwrap_or_default())
    }

    /// Names of the built-in format handlers.
    pub fn list_handlers() -> Vec<String> {
        MajikSignatureEmbedV1::list_handlers()
    }

    /// Extract all V2 signature records; unsigned files return an empty vector.
    pub fn extract_from(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Vec<MajikSignatureRecordV2>> {
        Ok(Self::read_envelope_optional(file, mime_type, force_fallback)?
            .map(|envelope| envelope.signatures().to_vec())
            .unwrap_or_default())
    }

    /// Remove embedded signature metadata and return the original file bytes.
    pub fn strip_from(file: &[u8], mime_type: Option<&str>, force_fallback: bool) -> R<Vec<u8>> {
        let mime_type = detect_mime_type(file, mime_type);
        let handler = resolve_handler(file, Some(&mime_type), force_fallback);
        handler.get().strip(file)
    }

    /// Build the existing Majik Notary v1 memo for a SHA3-512 V2 seal digest.
    pub fn build_chain_anchor_memo(seal_hash: &crate::core::hash::MajikHashJSON) -> R<String> {
        if HashAlgorithmId::parse(&seal_hash.alg)? != HashAlgorithmId::Sha3_512 {
            return Err(MajikSignatureError::validation(
                "The existing Majik Notary memo format only supports SHA3-512 seal hashes",
                Some("sealHash"),
            ));
        }
        if seal_hash.hash.len() != 128 || !seal_hash.hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(MajikSignatureError::validation(
                "Majik Notary v1 requires a 128-character hexadecimal SHA3-512 seal hash",
                Some("sealHash"),
            ));
        }
        Ok(format!(
            "{}{}",
            crate::core::constants::MAJIK_NOTARY_MEMO_DOMAIN,
            seal_hash.hash.to_ascii_lowercase()
        ))
    }

    /// Verify every signature in an embedded file and all envelope-level integrity commitments.
    pub fn verify_file(file: &[u8], options: Option<&VerifyFileV2Options>) -> R<FileVerificationV2> {
        let defaults = VerifyFileV2Options::default();
        let options = options.unwrap_or(&defaults);
        let mime_type = detect_mime_type(file, options.mime_type.as_deref());
        let handler = resolve_handler(file, Some(&mime_type), options.force_fallback);
        let handler_name = handler.get().name().to_string();
        let envelope = read_envelope(handler.get(), file)?;
        let original = handler.get().strip(file)?;
        Self::verify_detached_bytes(&original, &envelope, &handler_name, &mime_type, options)
    }

    /// Verify detached content bytes against an explicit V2 JSON/MJKSIG envelope.
    pub fn verify_file_detached(
        file: &[u8],
        envelope_input: &EnvelopeInputV2,
        options: Option<&VerifyFileV2Options>,
    ) -> R<FileVerificationV2> {
        let defaults = VerifyFileV2Options::default();
        let options = options.unwrap_or(&defaults);
        let mime_type = detect_mime_type(file, options.mime_type.as_deref());
        let handler = resolve_handler(file, Some(&mime_type), options.force_fallback);
        let handler_name = handler.get().name().to_string();
        let envelope = resolve_envelope(envelope_input)?;
        let original = handler.get().strip(file)?;
        Self::verify_detached_bytes(&original, &envelope, &handler_name, &mime_type, options)
    }

    /// Verify chronological signing order for an embedded V2 file.
    pub fn verify_file_order(
        file: &[u8],
        expected_order: &[ExpectedSignerV2],
        options: Option<&VerifyFileOrderV2Options>,
    ) -> R<SignatureOrderResultV2> {
        let defaults = VerifyFileOrderV2Options::default();
        let options = options.unwrap_or(&defaults);
        let verify_options = &options.verification;
        let mime_type = detect_mime_type(file, verify_options.mime_type.as_deref());
        let handler = resolve_handler(file, Some(&mime_type), verify_options.force_fallback);
        let envelope = read_envelope(handler.get(), file)?;
        let original = handler.get().strip(file)?;
        let order_options = VerifySignatureOrderV2Options {
            strict: options.strict,
            expected_signers: verify_options.expected_signers.clone(),
            allow_embedded_signers: verify_options.allow_embedded_signers,
            trusted_tsa_signers: options.trusted_tsa_signers.clone(),
            now: verify_options.now,
        };
        verify_signature_order_v2(&envelope, &original, expected_order, Some(&order_options))
    }

    /// Verify chronological signing order for detached V2 evidence.
    pub fn verify_detached_order(
        file: &[u8],
        envelope_input: &EnvelopeInputV2,
        expected_order: &[ExpectedSignerV2],
        options: Option<&VerifyFileOrderV2Options>,
    ) -> R<SignatureOrderResultV2> {
        let defaults = VerifyFileOrderV2Options::default();
        let options = options.unwrap_or(&defaults);
        let verify_options = &options.verification;
        let mime_type = detect_mime_type(file, verify_options.mime_type.as_deref());
        let handler = resolve_handler(file, Some(&mime_type), verify_options.force_fallback);
        let envelope = resolve_envelope(envelope_input)?;
        let original = Self::strip_revision_bytes(file, verify_options)?;
        let order_options = VerifySignatureOrderV2Options {
            strict: options.strict,
            expected_signers: verify_options.expected_signers.clone(),
            allow_embedded_signers: verify_options.allow_embedded_signers,
            trusted_tsa_signers: options.trusted_tsa_signers.clone(),
            now: verify_options.now,
        };
        let _ = handler;
        verify_signature_order_v2(&envelope, &original, expected_order, Some(&order_options))
    }

    /// Compatibility alias for detached order verification.
    pub fn verify_file_detached_order(
        file: &[u8],
        envelope_input: &EnvelopeInputV2,
        expected_order: &[ExpectedSignerV2],
        options: Option<&VerifyFileOrderV2Options>,
    ) -> R<SignatureOrderResultV2> {
        Self::verify_detached_order(file, envelope_input, expected_order, options)
    }

    /// Verify the latest embedded revision fully and earlier revisions by commitment.
    pub fn verify_file_chain(
        file: &[u8],
        options: Option<&VerifyFileV2Options>,
    ) -> R<FileChainVerificationV2> {
        let verification = Self::verify_file(file, options)?;
        Self::chain_result(verification)
    }

    /// Verify the latest detached revision fully and earlier revisions by commitment.
    pub fn verify_detached_chain(
        file: &[u8],
        envelope_input: &EnvelopeInputV2,
        options: Option<&VerifyFileV2Options>,
    ) -> R<FileChainVerificationV2> {
        let verification = Self::verify_file_detached(file, envelope_input, options)?;
        Self::chain_result(verification)
    }

    /// Compatibility alias for detached revision-chain verification.
    pub fn verify_file_detached_chain(
        file: &[u8],
        envelope_input: &EnvelopeInputV2,
        options: Option<&VerifyFileV2Options>,
    ) -> R<FileChainVerificationV2> {
        Self::verify_detached_chain(file, envelope_input, options)
    }

    fn chain_result(verification: FileVerificationV2) -> R<FileChainVerificationV2> {
        if !verification.revision_aware {
            return Err(MajikSignatureError::validation(
                "Cannot verify a revision chain because the envelope has no fileVersions",
                Some("fileVersions"),
            ));
        }
        let latest = verification
            .results
            .iter()
            .rev()
            .find(|result| !result.commitment_only)
            .map(|result| result.verification.clone())
            .unwrap_or_else(|| VerificationResultV2 {
                valid: false,
                timestamp: now_iso(),
                reason: Some("No signature matches the latest file revision".into()),
                ..Default::default()
            });
        let history = verification
            .results
            .iter()
            .filter(|result| result.commitment_only)
            .map(|result| RevisionCommitmentResultV2 {
                verification: result.verification.clone(),
                commitment_only: true,
                revision_version: result.revision_version,
            })
            .collect::<Vec<_>>();
        let chain_valid = verification.valid;
        Ok(FileChainVerificationV2 {
            latest,
            history,
            chain_valid,
            policy_integrity: verification.policy_integrity,
            version_chain_integrity: verification.version_chain_integrity,
            seal_integrity: verification.seal_integrity,
        })
    }

    /// Verify supplied archived revisions against an embedded V2 revision chain.
    pub fn verify_file_revisions(
        final_file: &[u8],
        revisions: &[&[u8]],
        options: Option<&VerifyFileRevisionsV2Options>,
    ) -> R<RevisionSetVerificationV2> {
        let defaults = VerifyFileRevisionsV2Options::default();
        let options = options.unwrap_or(&defaults);
        let verify_options = &options.verification;
        if revisions.len() >= crate::core::constants::MAX_FILE_VERSIONS {
            return Err(MajikSignatureError::validation(
                "Supplied revision count exceeds the configured maximum",
                Some("revisions"),
            ));
        }
        let mime_type = detect_mime_type(final_file, verify_options.mime_type.as_deref());
        let handler = resolve_handler(final_file, Some(&mime_type), verify_options.force_fallback);
        let envelope = read_envelope(handler.get(), final_file)?;
        let mut revision_inputs = revisions.to_vec();
        revision_inputs.push(final_file);
        Self::check_revision_set(&envelope, &revision_inputs, verify_options)
    }

    /// Verify supplied archived revisions against a detached V2 revision chain.
    pub fn verify_detached_revisions(
        final_file: &[u8],
        revisions: &[&[u8]],
        envelope_input: &EnvelopeInputV2,
        options: Option<&VerifyFileRevisionsV2Options>,
    ) -> R<RevisionSetVerificationV2> {
        let defaults = VerifyFileRevisionsV2Options::default();
        let options = options.unwrap_or(&defaults);
        let verify_options = &options.verification;
        if revisions.len() >= crate::core::constants::MAX_FILE_VERSIONS {
            return Err(MajikSignatureError::validation(
                "Supplied revision count exceeds the configured maximum",
                Some("revisions"),
            ));
        }
        let envelope = resolve_envelope(envelope_input)?;
        let mut revision_inputs = revisions.to_vec();
        revision_inputs.push(final_file);
        Self::check_revision_set(&envelope, &revision_inputs, verify_options)
    }

    /// Compatibility alias for detached revision-set verification.
    pub fn verify_file_revisions_detached(
        final_file: &[u8],
        revisions: &[&[u8]],
        envelope_input: &EnvelopeInputV2,
        options: Option<&VerifyFileRevisionsV2Options>,
    ) -> R<RevisionSetVerificationV2> {
        Self::verify_detached_revisions(final_file, revisions, envelope_input, options)
    }

    fn strip_revision_bytes(file: &[u8], options: &VerifyFileV2Options) -> R<Vec<u8>> {
        let mime_type = detect_mime_type(file, options.mime_type.as_deref());
        let handler = resolve_handler(file, Some(&mime_type), options.force_fallback);
        if let Some(payload) = handler.get().extract(file)?.filter(|payload| !payload.is_empty()) {
            // Validate any embedded payload before treating it as removable metadata.
            let _ = parse_embedded_v2(&payload)?;
        }
        handler.get().strip(file)
    }

    fn check_revision_set(
        envelope: &MajikSignatureEnvelopeV2,
        revision_files: &[&[u8]],
        options: &VerifyFileV2Options,
    ) -> R<RevisionSetVerificationV2> {
        let chain = envelope.file_versions();
        if chain.is_empty() {
            return Err(MajikSignatureError::validation(
                "This envelope has no fileVersions chain to verify against",
                Some("fileVersions"),
            ));
        }
        if revision_files.len() > chain.len()
            || revision_files.len() > crate::core::constants::MAX_FILE_VERSIONS
        {
            return Err(MajikSignatureError::validation(
                "Supplied revision set contains more files than the recorded chain or configured limit",
                Some("revisions"),
            ));
        }

        let policy_integrity = envelope.verify_policy_integrity();
        let version_chain_integrity = envelope.verify_version_chain_integrity();
        let seal_integrity = if envelope.is_sealed() { envelope.verify_seal() } else { integrity_ok() };

        let mut trusted = HashMap::new();
        if let Some(signers) = options.expected_signers.as_ref() {
            if signers.len() > 10_000 {
                return Err(MajikSignatureError::validation(
                    "expectedSigners exceeds the configured maximum",
                    Some("expectedSigners"),
                ));
            }
            for signer in signers {
                if trusted.insert(signer.signer_id.clone(), signer.clone()).is_some() {
                    return Err(MajikSignatureError::validation(
                        "Duplicate expected signer fingerprint",
                        Some("expectedSigners"),
                    ));
                }
            }
        }

        // Index recorded digests once. Each archive file is normalized and
        // hashed in isolation so historical buffers are not retained together.
        let mut target_indices: HashMap<String, Vec<usize>> = HashMap::new();
        let mut algorithms = Vec::<HashAlgorithmId>::new();
        for (index, entry) in chain.iter().enumerate() {
            let expected = MajikHash::from_json(&entry.content_hash)?;
            let digest_json = expected.to_json();
            let key = format!("{}:{}", digest_json.alg, digest_json.hash);
            target_indices.entry(key).or_default().push(index);
            if !algorithms.contains(&expected.alg()) {
                algorithms.push(expected.alg());
            }
        }

        let mut results_by_version: Vec<Option<RevisionCheckResultV2>> =
            (0..chain.len()).map(|_| None).collect();

        for raw_revision in revision_files {
            let bytes = Self::strip_revision_bytes(raw_revision, options)?;
            for algorithm in &algorithms {
                let digest = MajikHash::digest(&bytes, *algorithm).to_json();
                let key = format!("{}:{}", digest.alg, digest.hash);
                let Some(indices) = target_indices.get(&key) else {
                    continue;
                };

                for index in indices {
                    if results_by_version[*index].is_some() {
                        continue;
                    }
                    let entry = &chain[*index];
                    let expected_hash = MajikHash::from_json(&entry.content_hash)?;

                    if !version_chain_integrity.valid {
                        results_by_version[*index] = Some(RevisionCheckResultV2 {
                            version: entry.version,
                            status: RevisionCheckStatusV2::ChainBroken,
                            signer_id: None,
                            reason: version_chain_integrity
                                .reason
                                .clone()
                                .or_else(|| Some("V2 fileVersions chain integrity failed".into())),
                            content_hash: Some(entry.content_hash.clone()),
                            key_source: None,
                        });
                        continue;
                    }

                    let matching_signature = envelope.signatures().iter().find(|record| {
                        record.timestamp() == entry.timestamp
                            && !entry
                                .created_by
                                .as_deref()
                                .is_some_and(|creator| creator != record.signer_id())
                            && record.content_hash().is_ok_and(|value| value.equals(&expected_hash))
                    });
                    let Some(record) = matching_signature else {
                        results_by_version[*index] = Some(RevisionCheckResultV2 {
                            version: entry.version,
                            status: RevisionCheckStatusV2::Unmatched,
                            signer_id: None,
                            reason: Some(format!("No signature matches fileVersions[{}]", index)),
                            content_hash: Some(entry.content_hash.clone()),
                            key_source: None,
                        });
                        continue;
                    };

                    if record.payload_version() == 2 && record.version_chain_hash()?.is_none() {
                        results_by_version[*index] = Some(RevisionCheckResultV2 {
                            version: entry.version,
                            status: RevisionCheckStatusV2::ChainBroken,
                            signer_id: Some(record.signer_id().to_string()),
                            reason: Some(
                                "V2 revision signature is missing its signed versionChainHash".into(),
                            ),
                            content_hash: Some(entry.content_hash.clone()),
                            key_source: None,
                        });
                        continue;
                    }
                    if crate::protocol::v2::order::find_signature_revision_index(record, envelope)?
                        != Some(*index)
                    {
                        results_by_version[*index] = Some(RevisionCheckResultV2 {
                            version: entry.version,
                            status: RevisionCheckStatusV2::ChainBroken,
                            signer_id: Some(record.signer_id().to_string()),
                            reason: Some(
                                "versionChainHash does not match this revision's chain state".into(),
                            ),
                            content_hash: Some(entry.content_hash.clone()),
                            key_source: None,
                        });
                        continue;
                    }

                    let trusted_signer = trusted.get(record.signer_id());
                    if trusted_signer.is_none()
                        && options.expected_signers.is_some()
                        && !options.allow_embedded_signers
                    {
                        results_by_version[*index] = Some(RevisionCheckResultV2 {
                            version: entry.version,
                            status: RevisionCheckStatusV2::SignatureInvalid,
                            signer_id: Some(record.signer_id().to_string()),
                            reason: Some(format!(
                                "No trusted public-key set was supplied for signer {}",
                                record.signer_id()
                            )),
                            content_hash: Some(entry.content_hash.clone()),
                            key_source: None,
                        });
                        continue;
                    }

                    let embedded;
                    let signer = if let Some(signer) = trusted_signer {
                        signer
                    } else {
                        embedded = ExpectedSignerV2 {
                            signer_id: record.signer_id().to_string(),
                            keys: record.keys().to_vec(),
                        };
                        &embedded
                    };
                    if signer.signer_id != record.signer_id() {
                        results_by_version[*index] = Some(RevisionCheckResultV2 {
                            version: entry.version,
                            status: RevisionCheckStatusV2::SignatureInvalid,
                            signer_id: Some(record.signer_id().to_string()),
                            reason: Some("Resolved public keys identify a different signer".into()),
                            content_hash: Some(entry.content_hash.clone()),
                            key_source: None,
                        });
                        continue;
                    }

                    let verification = record.verify(&bytes, signer, options.now)?;
                    results_by_version[*index] = Some(RevisionCheckResultV2 {
                        version: entry.version,
                        status: if verification.valid {
                            RevisionCheckStatusV2::Verified
                        } else {
                            RevisionCheckStatusV2::SignatureInvalid
                        },
                        signer_id: Some(record.signer_id().to_string()),
                        reason: verification.reason,
                        content_hash: Some(entry.content_hash.clone()),
                        key_source: Some(if trusted_signer.is_some() { "caller" } else { "embedded" }.into()),
                    });
                }
            }
            // The normalized bytes are dropped before the next archived revision is read.
        }

        let results = chain
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                results_by_version[index].take().unwrap_or_else(|| RevisionCheckResultV2 {
                    version: entry.version,
                    status: RevisionCheckStatusV2::Unmatched,
                    signer_id: None,
                    reason: Some(format!("No supplied file matches fileVersions[{index}]")),
                    content_hash: Some(entry.content_hash.clone()),
                    key_source: None,
                })
            })
            .collect::<Vec<_>>();

        let all_valid = results.len() == chain.len()
            && results.iter().all(|result| result.status == RevisionCheckStatusV2::Verified)
            && policy_integrity.valid
            && version_chain_integrity.valid
            && seal_integrity.valid;
        let is_complete_set = results.iter().all(|result| result.status != RevisionCheckStatusV2::Unmatched);

        Ok(RevisionSetVerificationV2 {
            version: 2,
            all_valid,
            is_complete_set,
            results,
            policy_integrity,
            version_chain_integrity,
            seal_integrity,
        })
    }

    fn verify_detached_bytes(
        original: &[u8],
        envelope: &MajikSignatureEnvelopeV2,
        handler_name: &str,
        mime_type: &str,
        options: &VerifyFileV2Options,
    ) -> R<FileVerificationV2> {
        let mut trusted = HashMap::new();
        if let Some(signers) = options.expected_signers.as_ref() {
            if signers.len() > 10_000 {
                return Err(MajikSignatureError::validation(
                    "expectedSigners exceeds the configured maximum",
                    Some("expectedSigners"),
                ));
            }
            for signer in signers {
                if trusted.insert(signer.signer_id.clone(), signer.clone()).is_some() {
                    return Err(MajikSignatureError::validation(
                        "Duplicate expected signer fingerprint",
                        Some("expectedSigners"),
                    ));
                }
            }
        }

        let versions = envelope.file_versions();
        let revision_aware = !versions.is_empty();
        let latest_index = versions.len().checked_sub(1);
        let mut file_content_valid = !envelope.signatures().is_empty();
        let mut file_content_reason = None;
        let latest_bytes_match = if let Some(latest) = versions.last() {
            let expected = MajikHash::from_json(&latest.content_hash)?;
            let actual = MajikHash::digest(original, expected.alg());
            let matches = expected.equals(&actual);
            if !matches {
                file_content_valid = false;
                file_content_reason =
                    Some("Latest file bytes do not match the final fileVersions content hash".to_string());
            }
            matches
        } else {
            true
        };

        let mut latest_revision_signature_found = false;
        let mut results = Vec::with_capacity(envelope.signatures().len().max(1));
        if envelope.signatures().is_empty() {
            results.push(FileSignatureVerificationV2 {
                verification: VerificationResultV2 {
                    valid: false,
                    timestamp: now_iso(),
                    reason: Some("Envelope contains no signatures".into()),
                    ..Default::default()
                },
                key_source: VerificationKeySourceV2::Embedded,
                handler: handler_name.to_string(),
                commitment_only: false,
                revision_version: None,
            });
        } else {
            for record in envelope.signatures() {
                let signer = trusted.get(record.signer_id());
                let key_source = if signer.is_some() {
                    VerificationKeySourceV2::Caller
                } else {
                    VerificationKeySourceV2::Embedded
                };
                let fallback_signer = signer.cloned().unwrap_or_else(|| ExpectedSignerV2 {
                    signer_id: record.signer_id().to_string(),
                    keys: record.to_json().keys,
                });

                let (mut verification, commitment_only, revision_version) = if revision_aware {
                    match crate::protocol::v2::order::find_signature_revision_index(record, envelope)? {
                        Some(index) => {
                            let version = &versions[index];
                            if record.payload_version() == 2 && record.version_chain_hash()?.is_none() {
                                let mut result = record.verify_commitment(&fallback_signer, options.now)?;
                                result.valid = false;
                                result.reason =
                                    Some("V2 file signature is missing its revision-chain commitment".into());
                                (result, index < latest_index.unwrap_or(index), Some(version.version))
                            } else if Some(index) == latest_index {
                                (
                                    record.verify(original, &fallback_signer, options.now)?,
                                    false,
                                    Some(version.version),
                                )
                            } else {
                                (
                                    record.verify_commitment(&fallback_signer, options.now)?,
                                    true,
                                    Some(version.version),
                                )
                            }
                        }
                        None => {
                            let mut result = record.verify_commitment(&fallback_signer, options.now)?;
                            result.valid = false;
                            result.reason =
                                Some("No fileVersions entry matches this signature's signed revision".into());
                            (result, true, None)
                        }
                    }
                } else {
                    (record.verify(original, &fallback_signer, options.now)?, false, None)
                };

                if revision_aware && revision_version == latest_index.map(|i| versions[i].version) {
                    latest_revision_signature_found = true;
                }

                if signer.is_none() && options.expected_signers.is_some() && !options.allow_embedded_signers {
                    verification.valid = false;
                    verification.reason = Some(format!(
                        "No trusted public-key set was supplied for signer {}",
                        record.signer_id()
                    ));
                }
                if revision_aware
                    && !latest_bytes_match
                    && revision_version == latest_index.map(|i| versions[i].version)
                {
                    verification.valid = false;
                    verification.reason = file_content_reason.clone();
                }
                if revision_version == latest_index.map(|i| versions[i].version) && !verification.valid {
                    file_content_valid = false;
                    if file_content_reason.is_none() {
                        file_content_reason = verification.reason.clone();
                    }
                }

                results.push(FileSignatureVerificationV2 {
                    verification,
                    key_source,
                    handler: handler_name.to_string(),
                    commitment_only,
                    revision_version,
                });
            }
        }

        if revision_aware && !latest_revision_signature_found {
            file_content_valid = false;
            file_content_reason.get_or_insert_with(|| {
                "No signature matches the latest file revision".into()
            });
        }

        let policy_integrity = envelope.verify_policy_integrity();
        let base_version_integrity = envelope.verify_version_chain_integrity();
        let signature_revision_integrity = envelope.verify_signature_revision_integrity();
        let version_chain_integrity =
            if !base_version_integrity.valid { base_version_integrity } else { signature_revision_integrity };
        let seal_integrity = if envelope.is_sealed() { envelope.verify_seal() } else { integrity_ok() };
        let signatures_valid = results.iter().all(|result| result.verification.valid);
        let valid = signatures_valid
            && file_content_valid
            && policy_integrity.valid
            && version_chain_integrity.valid
            && seal_integrity.valid;
        let reason =
            if valid {
                None
            } else {
                results
                    .iter()
                    .find_map(|result| {
                        if !result.verification.valid {
                            result.verification.reason.clone()
                        } else {
                            None
                        }
                    })
                    .or(file_content_reason)
                    .or_else(|| policy_integrity.reason.clone())
                    .or_else(|| version_chain_integrity.reason.clone())
                    .or_else(|| seal_integrity.reason.clone())
                    .or_else(|| Some("V2 file verification failed".into()))
            };
        Ok(FileVerificationV2 {
            valid,
            revision_aware,
            file_content_valid,
            results,
            envelope: Some(envelope.to_json()),
            handler: handler_name.to_string(),
            mime_type: mime_type.to_string(),
            policy_integrity,
            version_chain_integrity,
            seal_integrity,
            reason,
        })
    }

    /// Seal a file's existing embedded V2 envelope without changing signer records.
    pub fn seal_file(
        file: &[u8],
        sealed_by: &str,
        timestamp: Option<&str>,
        mime_type: Option<&str>,
        force_fallback: bool,
        hash_algorithm: Option<HashAlgorithmId>,
    ) -> R<(Vec<u8>, MultiSigEnvelopeV2JSON, String, String)> {
        let mime_type = detect_mime_type(file, mime_type);
        let handler = resolve_handler(file, Some(&mime_type), force_fallback);
        let raw = handler.get().extract(file)?.filter(|payload| !payload.is_empty()).ok_or_else(|| {
            MajikSignatureError::validation(
                "Cannot seal a file without an embedded signature envelope",
                Some("file"),
            )
        })?;
        let envelope = parse_embedded_v2(&raw)?;
        let timestamp = timestamp.map(str::to_string).unwrap_or_else(now_iso);
        let sealed = envelope.with_seal(sealed_by, &timestamp, hash_algorithm)?;
        let original = handler.get().strip(file)?;
        let payload = serialize_embedded_v2(&sealed)?;
        let blob = handler.get().embed(&original, &payload)?;
        Ok((blob, sealed.to_json(), handler.get().name().to_string(), mime_type))
    }
}
