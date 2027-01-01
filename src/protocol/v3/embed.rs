//! V3-native file signing, detached evidence, and verification.
use majik_key::{KeyId, MajikKey};

use crate::core::algorithm_policy::SignatureAlgorithmPolicyProvider;
use crate::core::embed::embedded_envelope_codec_v3::{
    parse_embedded_envelope_v3, serialize_embedded_envelope_v3,
};
use crate::core::embed::fallback::FallbackHandler;
use crate::core::embed::types::FormatHandler;
use crate::core::embed::utils::detect_mime_type;
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{bytes_to_base64, HashAlgorithmId, MajikHash};
use crate::core::signature::{SignatureHandlerRegistry, DEFAULT_SIGNATURE_ALGORITHMS};
use crate::protocol::v1::embed::MajikSignatureEmbed as MajikSignatureEmbedV1;
use crate::protocol::v3::envelope::MajikSignatureEnvelopeV3;
use crate::protocol::v3::signature::MajikSignatureRecordV3;
use crate::protocol::v3::types::{
    EnvelopeAlgorithmRuleV3, EnvelopePolicyOptionsV3, EnvelopePolicyV3, ExpectedSignerV3,
    MajikSignatureV3JSON, MultiSigEnvelopeV3JSON, SealOptionsV3, SealVerificationV3, SignOptionsV3,
    SignerKeyEntryV3, VerifyEnvelopeOptionsV3,
};
use std::sync::Arc;

type R<T> = MajikSignatureResult<T>;

/// Version-3 file embedding and detached-evidence operations.
pub struct MajikSignatureEmbedV3;

/// V3 envelope input accepted by file and detached workflows.
#[derive(Debug, Clone)]
pub enum EnvelopeInputV3 {
    /// Validated logical V3 JSON.
    Json(Box<MultiSigEnvelopeV3JSON>),
    /// An already parsed V3 envelope.
    Envelope(Box<MajikSignatureEnvelopeV3>),
    /// Complete standard MJKSIG CBOR container bytes.
    Mjksig(Vec<u8>),
}

/// Options for signing a V3 file into an embedded or detached envelope.
#[derive(Clone, Default)]
pub struct SignFileV3Options {
    /// Exact signature algorithms selected for this signer.
    pub algorithms: Option<Vec<String>>,
    /// Issuer algorithm set, used when establishing a new V3 envelope.
    pub issuer_algorithms: Option<Vec<String>>,
    /// Hash algorithm for original file bytes; defaults to SHA-256.
    pub hash_algorithm: Option<HashAlgorithmId>,
    /// Optional signed content-type metadata; defaults to detected MIME type.
    pub content_type: Option<String>,
    /// Optional canonical signature timestamp.
    pub timestamp: Option<String>,
    /// Optional expiry timestamp.
    pub valid_until: Option<String>,
    /// Optional revision-chain commitment.
    pub version_chain_hash: Option<MajikHash>,
    /// Optional SignRoom context commitment.
    pub session_context_hash: Option<MajikHash>,
    /// Existing V3 envelope to extend.
    pub existing_envelope: Option<EnvelopeInputV3>,
    /// Policy rules for the issuer's first signature.
    pub policy: Option<EnvelopePolicyOptionsV3>,
    /// Caller-owned algorithm lifecycle provider.
    pub algorithm_policy_provider: Option<Arc<dyn SignatureAlgorithmPolicyProvider>>,
    /// Optional MIME type hint.
    pub mime_type: Option<String>,
    /// Force universal trailer embedding instead of format detection.
    pub force_fallback: bool,
}

/// Verification options for embedded or detached V3 file workflows.
#[derive(Clone, Default)]
pub struct VerifyFileV3Options {
    /// Full caller-controlled envelope verification requirements.
    pub verification: VerifyEnvelopeOptionsV3,
    /// Optional MIME type hint.
    pub mime_type: Option<String>,
    /// Force universal trailer extraction.
    pub force_fallback: bool,
}

/// Result of signing and embedding a V3 envelope.
#[derive(Debug, Clone)]
pub struct SignFileV3Result {
    /// Signed file bytes.
    pub blob: Vec<u8>,
    /// Logical envelope written into the file.
    pub envelope: MultiSigEnvelopeV3JSON,
    /// Signature record appended by this signing operation.
    pub signature: MajikSignatureV3JSON,
    /// Selected file-format handler.
    pub handler: String,
    /// Resolved MIME type.
    pub mime_type: String,
}

/// Result of signing a file while retaining the envelope as a detached MJKSIG sidecar.
#[derive(Debug, Clone)]
pub struct SignFileDetachedV3Result {
    /// Canonical unsigned file bytes.
    pub blob: Vec<u8>,
    /// Logical V3 envelope.
    pub envelope: MultiSigEnvelopeV3JSON,
    /// Signature record appended by this operation.
    pub signature: MajikSignatureV3JSON,
    /// Detached MJKSIG CBOR container.
    pub mjksig: Vec<u8>,
    /// Selected file-format handler.
    pub handler: String,
    /// Resolved MIME type.
    pub mime_type: String,
}

/// Verification output plus the parsed logical envelope and file-handler metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileVerificationV3 {
    /// Envelope signature, policy, trust, seal and TSA verification outcomes.
    pub verification: crate::protocol::v3::types::EnvelopeVerificationV3,
    /// Parsed logical V3 envelope.
    pub envelope: MultiSigEnvelopeV3JSON,
    /// Selected file-format handler.
    pub handler: String,
    /// Resolved MIME type.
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

fn read_embedded_envelope(handler: &dyn FormatHandler, bytes: &[u8]) -> R<Option<MajikSignatureEnvelopeV3>> {
    match handler.extract(bytes)? {
        Some(payload) if !payload.is_empty() => parse_embedded_envelope_v3(&payload).map(Some),
        _ => Ok(None),
    }
}

fn resolve_envelope(input: &EnvelopeInputV3) -> R<MajikSignatureEnvelopeV3> {
    match input {
        EnvelopeInputV3::Json(value) => MajikSignatureEnvelopeV3::from_json((**value).clone()),
        EnvelopeInputV3::Envelope(value) => Ok((**value).clone()),
        EnvelopeInputV3::Mjksig(bytes) => MajikSignatureEnvelopeV3::from_mjksig_bytes(bytes),
    }
}

fn selected_algorithms(options: &SignFileV3Options) -> R<Vec<String>> {
    let selected = options
        .algorithms
        .clone()
        .or_else(|| options.issuer_algorithms.clone())
        .unwrap_or_else(|| DEFAULT_SIGNATURE_ALGORITHMS.iter().map(ToString::to_string).collect());
    SignatureHandlerRegistry::resolve(&selected)
}

fn expected_signer_for_key(key: &MajikKey, algorithms: &[String]) -> R<ExpectedSignerV3> {
    if key.is_locked() {
        return Err(MajikSignatureError::key("MajikKey is locked. Call unlock() before signing."));
    }
    let mut keys = Vec::with_capacity(algorithms.len());
    for algorithm in algorithms {
        let info = SignatureHandlerRegistry::require(algorithm)?;
        let key_id = KeyId::parse(algorithm).ok_or_else(|| {
            MajikSignatureError::validation(
                format!("No Majik Key identifier is registered for {algorithm}"),
                Some("algorithms"),
            )
        })?;
        let public_key = key.get_public_key(key_id).map_err(|error| {
            MajikSignatureError::key_with_cause(format!("Failed to read public key for {algorithm}"), error)
        })?;
        if public_key.len() != info.public_key_bytes {
            return Err(MajikSignatureError::key(format!(
                "Public key for {algorithm} must contain exactly {} bytes",
                info.public_key_bytes
            )));
        }
        keys.push(SignerKeyEntryV3 { id: algorithm.clone(), public_key: bytes_to_base64(&public_key) });
    }
    keys.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(ExpectedSignerV3 { signer_id: key.fingerprint().to_string(), keys })
}

fn create_policy(
    key: &MajikKey,
    algorithms: &[String],
    options: Option<&EnvelopePolicyOptionsV3>,
) -> EnvelopePolicyV3 {
    let default = EnvelopePolicyOptionsV3 {
        signers: crate::protocol::v3::types::EnvelopeSignerRuleV3::Open,
        algorithms: EnvelopeAlgorithmRuleV3::Issuer,
        required_signers: None,
        quorum: None,
    };
    let options = options.unwrap_or(&default);
    let mut issuer_algorithms = algorithms.to_vec();
    issuer_algorithms.sort();
    issuer_algorithms.dedup();
    EnvelopePolicyV3 {
        version: 3,
        issuer_signer_id: key.fingerprint().to_string(),
        issuer_algorithms,
        signers: options.signers.clone(),
        algorithms: options.algorithms.clone(),
        required_signers: options.required_signers.clone(),
        quorum: options.quorum,
    }
}

fn build_record(
    content: &[u8],
    key: &MajikKey,
    envelope: &MajikSignatureEnvelopeV3,
    algorithms: &[String],
    options: &SignFileV3Options,
    mime_type: &str,
) -> R<MajikSignatureRecordV3> {
    let hash_algorithm = options.hash_algorithm.unwrap_or(HashAlgorithmId::Sha256);
    let previous_signature_hash =
        envelope.signatures().last().map(MajikSignatureRecordV3::hash_for_chain).transpose()?;
    let sign_options = SignOptionsV3 {
        algorithms: Some(algorithms.to_vec()),
        hash_algorithm: Some(hash_algorithm),
        content_type: options.content_type.clone().or_else(|| Some(mime_type.to_string())),
        timestamp: options.timestamp.clone(),
        valid_until: options.valid_until.clone(),
        policy_hash: envelope.create_policy_hash(hash_algorithm)?,
        version_chain_hash: options.version_chain_hash.clone(),
        session_context_hash: options.session_context_hash.clone(),
        previous_signature_hash,
    };
    MajikSignatureRecordV3::sign_with_algorithm_policy(
        content,
        key,
        &sign_options,
        options.algorithm_policy_provider.as_deref(),
    )
}

fn prepare_existing_or_empty(
    file: &[u8],
    handler: &dyn FormatHandler,
    key: &MajikKey,
    options: &SignFileV3Options,
    algorithms: &[String],
) -> R<MajikSignatureEnvelopeV3> {
    let embedded = read_embedded_envelope(handler, file)?;
    let supplied = options.existing_envelope.as_ref().map(resolve_envelope).transpose()?;
    if let (Some(existing), Some(input)) = (&embedded, &supplied) {
        if existing.to_json() != input.to_json() {
            return Err(MajikSignatureError::validation(
                "Supplied V3 envelope does not match the V3 envelope embedded in the file",
                Some("existingEnvelope"),
            ));
        }
    }
    let envelope = supplied.or(embedded);
    if let Some(envelope) = envelope {
        if options.policy.is_some() {
            return Err(MajikSignatureError::validation(
                "A V3 co-sign operation cannot replace the issuer-authenticated policy",
                Some("policy"),
            ));
        }
        return Ok(envelope);
    }
    MajikSignatureEnvelopeV3::empty(create_policy(key, algorithms, options.policy.as_ref()))
}

impl MajikSignatureEmbedV3 {
    /// Return the format handler's canonical unsigned bytes for file signing or verification.
    pub fn prepare_detached_content(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<(Vec<u8>, String, String)> {
        let mime = detect_mime_type(file, mime_type);
        let handler = resolve_handler(file, Some(&mime), force_fallback);
        let content = handler.get().strip(file)?;
        Ok((content, handler.get().name().to_string(), mime))
    }

    /// Derive a caller-usable signer key descriptor from a Majik Key.
    ///
    /// This only extracts public material; it does not establish trust.
    pub fn expected_signer_from_key(key: &MajikKey, algorithms: &[String]) -> R<ExpectedSignerV3> {
        expected_signer_for_key(key, algorithms)
    }

    /// Sign a file and embed a new V3 signature envelope.
    pub fn sign_file(
        file: &[u8],
        key: &MajikKey,
        options: Option<&SignFileV3Options>,
    ) -> R<SignFileV3Result> {
        let defaults = SignFileV3Options::default();
        let options = options.unwrap_or(&defaults);
        let mime =
            options.mime_type.as_deref().map(str::to_string).unwrap_or_else(|| detect_mime_type(file, None));
        let handler = resolve_handler(file, Some(&mime), options.force_fallback);
        let original = handler.get().strip(file)?;
        let algorithms = selected_algorithms(options)?;
        let envelope = prepare_existing_or_empty(file, handler.get(), key, options, &algorithms)?;
        if envelope.is_sealed() {
            return Err(MajikSignatureError::validation("Cannot sign a sealed V3 envelope", Some("seal")));
        }
        if envelope.signature_count() == 0 && envelope.policy().issuer_algorithms != algorithms {
            return Err(MajikSignatureError::validation(
                "V3 issuer algorithm set does not match the selected signing algorithms",
                Some("algorithms"),
            ));
        }
        let signature = build_record(&original, key, &envelope, &algorithms, options, &mime)?;
        let envelope = envelope.with_signature(&signature)?;
        let serialized = serialize_embedded_envelope_v3(&envelope)?;
        let blob = handler.get().embed(&original, &serialized)?;
        Ok(SignFileV3Result {
            blob,
            envelope: envelope.to_json(),
            signature: signature.to_json(),
            handler: handler.get().name().to_string(),
            mime_type: mime,
        })
    }

    /// Sign a file and return its clean bytes with a detached MJKSIG V3 sidecar.
    pub fn sign_file_detached(
        file: &[u8],
        key: &MajikKey,
        options: Option<&SignFileV3Options>,
    ) -> R<SignFileDetachedV3Result> {
        let defaults = SignFileV3Options::default();
        let options = options.unwrap_or(&defaults);
        let mime =
            options.mime_type.as_deref().map(str::to_string).unwrap_or_else(|| detect_mime_type(file, None));
        let handler = resolve_handler(file, Some(&mime), options.force_fallback);
        let original = handler.get().strip(file)?;
        let algorithms = selected_algorithms(options)?;
        let envelope = prepare_existing_or_empty(file, handler.get(), key, options, &algorithms)?;
        if envelope.is_sealed() {
            return Err(MajikSignatureError::validation("Cannot sign a sealed V3 envelope", Some("seal")));
        }
        if envelope.signature_count() == 0 && envelope.policy().issuer_algorithms != algorithms {
            return Err(MajikSignatureError::validation(
                "V3 issuer algorithm set does not match the selected signing algorithms",
                Some("algorithms"),
            ));
        }
        let signature = build_record(&original, key, &envelope, &algorithms, options, &mime)?;
        let envelope = envelope.with_signature(&signature)?;
        let mjksig = envelope.to_mjksig_bytes()?;
        Ok(SignFileDetachedV3Result {
            blob: original,
            envelope: envelope.to_json(),
            signature: signature.to_json(),
            mjksig,
            handler: handler.get().name().to_string(),
            mime_type: mime,
        })
    }

    /// Extract a logical V3 envelope from a supported file, if one is embedded.
    pub fn extract_envelope(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<(Option<MajikSignatureEnvelopeV3>, String, String)> {
        let mime = detect_mime_type(file, mime_type);
        let handler = resolve_handler(file, Some(&mime), force_fallback);
        let envelope = read_embedded_envelope(handler.get(), file)?;
        Ok((envelope, handler.get().name().to_string(), mime))
    }

    /// Verify an embedded V3 file using the full caller-controlled envelope trust policy.
    pub fn verify_file(file: &[u8], options: Option<&VerifyFileV3Options>) -> R<FileVerificationV3> {
        let defaults = VerifyFileV3Options::default();
        let options = options.unwrap_or(&defaults);
        let mime =
            options.mime_type.as_deref().map(str::to_string).unwrap_or_else(|| detect_mime_type(file, None));
        let handler = resolve_handler(file, Some(&mime), options.force_fallback);
        let envelope = read_embedded_envelope(handler.get(), file)?.ok_or_else(|| {
            MajikSignatureError::validation("No V3 envelope is embedded in this file", Some("file"))
        })?;
        let original = handler.get().strip(file)?;
        let mut verification_options = options.verification.clone();
        verification_options.content = Some(original);
        let verification = envelope.verify(&verification_options)?;
        Ok(FileVerificationV3 {
            verification,
            envelope: envelope.to_json(),
            handler: handler.get().name().to_string(),
            mime_type: mime,
        })
    }

    /// Verify detached bytes against a supplied V3 envelope model or MJKSIG sidecar.
    pub fn verify_file_detached(
        file: &[u8],
        input: &EnvelopeInputV3,
        options: Option<&VerifyFileV3Options>,
    ) -> R<FileVerificationV3> {
        let defaults = VerifyFileV3Options::default();
        let options = options.unwrap_or(&defaults);
        let envelope = resolve_envelope(input)?;
        let mime =
            options.mime_type.as_deref().map(str::to_string).unwrap_or_else(|| detect_mime_type(file, None));
        let handler = resolve_handler(file, Some(&mime), options.force_fallback);
        let original = handler.get().strip(file)?;
        let mut verification_options = options.verification.clone();
        verification_options.content = Some(original);
        let verification = envelope.verify(&verification_options)?;
        Ok(FileVerificationV3 {
            verification,
            envelope: envelope.to_json(),
            handler: handler.get().name().to_string(),
            mime_type: mime,
        })
    }

    /// Verify an embedded V3 file against one caller-held key and require its identity.
    pub fn verify_file_with_key(
        file: &[u8],
        key: &MajikKey,
        options: Option<&VerifyFileV3Options>,
    ) -> R<FileVerificationV3> {
        let defaults = VerifyFileV3Options::default();
        let options = options.unwrap_or(&defaults);
        let (envelope, _, _) =
            Self::extract_envelope(file, options.mime_type.as_deref(), options.force_fallback)?;
        let envelope = envelope.ok_or_else(|| {
            MajikSignatureError::validation("No V3 envelope is embedded in this file", Some("file"))
        })?;
        let record =
            envelope.signatures().iter().find(|record| record.signer_id() == key.fingerprint()).ok_or_else(
                || {
                    MajikSignatureError::verification(
                        "The supplied Majik Key does not identify a V3 envelope signer",
                    )
                },
            )?;
        let expected = expected_signer_for_key(key, &record.algorithms())?;
        let mut verification = options.clone();
        verification.verification.expected_signers.push(expected);
        verification.verification.required_signers.push(key.fingerprint().to_string());
        verification.verification.allow_embedded_signers = true;
        verification.verification.require_trusted_signers = Some(true);
        Self::verify_file(file, Some(&verification))
    }

    /// Seal an existing embedded V3 envelope without rewriting participant records.
    pub fn seal_file(
        file: &[u8],
        key: &MajikKey,
        options: Option<&SealOptionsV3>,
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<(Vec<u8>, MultiSigEnvelopeV3JSON, String, String)> {
        let mime = detect_mime_type(file, mime_type);
        let handler = resolve_handler(file, Some(&mime), force_fallback);
        let envelope = read_embedded_envelope(handler.get(), file)?.ok_or_else(|| {
            MajikSignatureError::validation(
                "Cannot seal a file without an embedded V3 envelope",
                Some("file"),
            )
        })?;
        let defaults = SealOptionsV3::default();
        let sealed = envelope.with_seal(key, options.unwrap_or(&defaults))?;
        let original = handler.get().strip(file)?;
        let payload = serialize_embedded_envelope_v3(&sealed)?;
        let blob = handler.get().embed(&original, &payload)?;
        Ok((blob, sealed.to_json(), handler.get().name().to_string(), mime))
    }

    /// Verify the authenticated seal in an embedded V3 envelope.
    pub fn verify_seal_file(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
        expected_sealer: Option<&ExpectedSignerV3>,
    ) -> R<SealVerificationV3> {
        let (envelope, _, _) = Self::extract_envelope(file, mime_type, force_fallback)?;
        Ok(match envelope {
            Some(envelope) => envelope.verify_seal(expected_sealer),
            None => SealVerificationV3 {
                valid: false,
                cryptographically_valid: false,
                trusted: false,
                sealed_by: None,
                timestamp: None,
                snapshot_hash: None,
                reason: Some("No V3 envelope is embedded in this file".to_string()),
            },
        })
    }

    /// Attach a previously issued request-bound timestamp token to one embedded signer record.
    pub fn attach_tsa_file(
        file: &[u8],
        signer_id: &str,
        token: crate::protocol::v3::types::MajikTimestampV3,
        options: &crate::protocol::v3::types::TSAVerificationOptionsV3,
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<(Vec<u8>, MultiSigEnvelopeV3JSON, String, String)> {
        let mime = detect_mime_type(file, mime_type);
        let handler = resolve_handler(file, Some(&mime), force_fallback);
        let envelope = read_embedded_envelope(handler.get(), file)?.ok_or_else(|| {
            MajikSignatureError::validation(
                "Cannot attach a V3 TSA token without an embedded V3 envelope",
                Some("file"),
            )
        })?;
        if envelope.is_sealed() {
            return Err(MajikSignatureError::validation(
                "Cannot attach a TSA token after the envelope has been sealed",
                Some("seal"),
            ));
        }
        let mut replacement = None;
        let mut signatures = Vec::with_capacity(envelope.signatures().len());
        for record in envelope.signatures() {
            if record.signer_id() == signer_id {
                replacement = Some(record.with_tsa(token.clone(), options)?);
                signatures.push(replacement.as_ref().expect("replacement was just assigned").clone());
            } else {
                signatures.push(record.clone());
            }
        }
        if replacement.is_none() {
            return Err(MajikSignatureError::validation(
                "Signer ID is not present in the V3 envelope",
                Some("signerId"),
            ));
        }
        let updated = MajikSignatureEnvelopeV3::from_json(MultiSigEnvelopeV3JSON {
            version: 3,
            alg: signatures
                .iter()
                .flat_map(MajikSignatureRecordV3::algorithms)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect(),
            policy: envelope.policy(),
            signatures: signatures.iter().map(MajikSignatureRecordV3::to_json).collect(),
            seal: None,
        })?;
        let original = handler.get().strip(file)?;
        let blob = handler.get().embed(&original, &serialize_embedded_envelope_v3(&updated)?)?;
        Ok((blob, updated.to_json(), handler.get().name().to_string(), mime))
    }
}
