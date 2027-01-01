//! Executable protocol V3 handler and application-facing workflow facade.

use std::sync::{Arc, LazyLock};

use majik_key::{KeyId, MajikKey};

use crate::core::algorithm_policy::{
    evaluate_signature_algorithm_policy, SignatureAlgorithmOperation, SignatureAlgorithmPolicyProvider,
    SignatureAlgorithmPolicyRequest,
};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{bytes_to_base64, HashAlgorithmId, MajikHash};
use crate::core::implementations::{
    ProtocolCapability, ProtocolImplementation, ProtocolImplementationDescriptor, ProtocolVersion,
};
use crate::core::signature::{SignatureHandlerRegistry, DEFAULT_SIGNATURE_ALGORITHMS};
use crate::protocol::v3::embed::{
    EnvelopeInputV3, FileVerificationV3, MajikSignatureEmbedV3, SignFileDetachedV3Result, SignFileV3Options,
    SignFileV3Result, VerifyFileV3Options,
};
use crate::protocol::v3::envelope::MajikSignatureEnvelopeV3;
use crate::protocol::v3::signature::MajikSignatureRecordV3;
use crate::protocol::v3::types::{
    EnvelopeAlgorithmRuleV3, EnvelopePolicyV3, EnvelopeQuorumV3, EnvelopeSignerRuleV3,
    EnvelopeVerificationV3, ExpectedSignerV3, MajikSignatureCompactV3JSON, MajikSignatureV3JSON,
    MajikTSARequestV3, MajikTimestampV3 as TimestampWireV3, SealOptionsV3, SealVerificationV3, SignOptionsV3,
    SignTSAOptionsV3, SignerKeyEntryV3, TSAVerificationOptionsV3, TSAVerificationResultV3,
    VerificationResultV3, VerifyEnvelopeOptionsV3, VerifyOptionsV3,
};

type R<T> = MajikSignatureResult<T>;

static V3_DESCRIPTOR: LazyLock<ProtocolImplementationDescriptor> =
    LazyLock::new(|| ProtocolImplementationDescriptor {
        version: ProtocolVersion::V3,
        name: "majik-signature-v3".to_string(),
        capabilities: vec![
            ProtocolCapability::SignatureRecords,
            ProtocolCapability::MultiSignatureEnvelope,
            ProtocolCapability::IssuerPolicy,
            ProtocolCapability::DeterministicCbor,
            ProtocolCapability::AuthenticatedSigningOrder,
            ProtocolCapability::AuthenticatedSeals,
            ProtocolCapability::CallerTrust,
            ProtocolCapability::TrustedTimestamps,
            ProtocolCapability::AuthenticatedManifest,
            ProtocolCapability::BatchOperations,
            ProtocolCapability::SessionContext,
            ProtocolCapability::RevisionChains,
            ProtocolCapability::ChainAnchors,
        ],
        can_sign: true,
        can_verify: true,
    });

/// Options for creating an issuer-first V3 envelope and its first signature.
#[derive(Clone)]
pub struct CreateEnvelopeV3Options {
    /// Optional signer allowlist; defaults to open enrollment.
    pub signers: EnvelopeSignerRuleV3,
    /// Algorithm policy; defaults to the issuer's exact algorithm set.
    pub algorithms: EnvelopeAlgorithmRuleV3,
    /// Identities required by the issuer policy.
    pub required_signers: Option<Vec<String>>,
    /// Minimum number of distinct trusted participants.
    pub quorum: Option<EnvelopeQuorumV3>,
    /// Exact issuer algorithm set; defaults to the crate's V3 signature profile.
    pub issuer_algorithms: Option<Vec<String>>,
    /// Digest algorithm used for the original content.
    pub hash_algorithm: Option<HashAlgorithmId>,
    /// Canonical timestamp override.
    pub timestamp: Option<String>,
    /// Signed content-type metadata.
    pub content_type: Option<String>,
    /// Optional expiry timestamp.
    pub valid_until: Option<String>,
    /// Optional SignRoom context commitment.
    pub session_context_hash: Option<MajikHash>,
    /// Caller-owned lifecycle policy for every issuer algorithm.
    pub algorithm_policy_provider: Option<Arc<dyn SignatureAlgorithmPolicyProvider>>,
}

impl Default for CreateEnvelopeV3Options {
    fn default() -> Self {
        Self {
            signers: EnvelopeSignerRuleV3::Open,
            algorithms: EnvelopeAlgorithmRuleV3::Issuer,
            required_signers: None,
            quorum: None,
            issuer_algorithms: None,
            hash_algorithm: Some(HashAlgorithmId::Sha256),
            timestamp: None,
            content_type: None,
            valid_until: None,
            session_context_hash: None,
            algorithm_policy_provider: None,
        }
    }
}

impl std::fmt::Debug for CreateEnvelopeV3Options {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CreateEnvelopeV3Options")
            .field("signers", &self.signers)
            .field("algorithms", &self.algorithms)
            .field("required_signers", &self.required_signers)
            .field("quorum", &self.quorum)
            .field("issuer_algorithms", &self.issuer_algorithms)
            .field("hash_algorithm", &self.hash_algorithm)
            .field("timestamp", &self.timestamp)
            .field("content_type", &self.content_type)
            .field("valid_until", &self.valid_until)
            .field("session_context_hash", &self.session_context_hash)
            .field("algorithm_policy_provider", &self.algorithm_policy_provider.is_some())
            .finish()
    }
}

/// Options for appending a new V3 participant signature.
#[derive(Clone, Default)]
pub struct CoSignV3Options {
    /// Explicit algorithm set; defaults to the issuer policy's algorithms.
    pub algorithms: Option<Vec<String>>,
    /// Content digest algorithm; defaults to SHA-256.
    pub hash_algorithm: Option<HashAlgorithmId>,
    /// Canonical signature timestamp override.
    pub timestamp: Option<String>,
    /// Optional signed content-type metadata.
    pub content_type: Option<String>,
    /// Optional expiry timestamp.
    pub valid_until: Option<String>,
    /// Optional SignRoom context commitment.
    pub session_context_hash: Option<MajikHash>,
    /// Caller-owned lifecycle policy for the selected algorithms.
    pub algorithm_policy_provider: Option<Arc<dyn SignatureAlgorithmPolicyProvider>>,
}

impl std::fmt::Debug for CoSignV3Options {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CoSignV3Options")
            .field("algorithms", &self.algorithms)
            .field("hash_algorithm", &self.hash_algorithm)
            .field("timestamp", &self.timestamp)
            .field("content_type", &self.content_type)
            .field("valid_until", &self.valid_until)
            .field("session_context_hash", &self.session_context_hash)
            .field("algorithm_policy_provider", &self.algorithm_policy_provider.is_some())
            .finish()
    }
}

/// Executable V3 protocol handler, separate from legacy V1/V2 dispatch.
#[derive(Debug, Clone, Copy, Default)]
pub struct MajikSignatureV3;

impl ProtocolImplementation for MajikSignatureV3 {
    fn descriptor(&self) -> &ProtocolImplementationDescriptor {
        &V3_DESCRIPTOR
    }
}

impl MajikSignatureV3 {
    /// Logical protocol version implemented by this handler.
    pub const VERSION: u8 = 3;

    /// Return this handler's immutable capability descriptor.
    pub fn implementation_descriptor() -> &'static ProtocolImplementationDescriptor {
        &V3_DESCRIPTOR
    }

    /// Sign bytes into a V3 record. The caller must supply the issuer policy commitment.
    pub fn sign(content: &[u8], key: &MajikKey, options: &SignOptionsV3) -> R<MajikSignatureRecordV3> {
        MajikSignatureRecordV3::sign(content, key, options)
    }

    /// Sign bytes after applying the caller's algorithm lifecycle policy.
    pub fn sign_with_algorithm_policy(
        content: &[u8],
        key: &MajikKey,
        options: &SignOptionsV3,
        provider: Option<&dyn SignatureAlgorithmPolicyProvider>,
    ) -> R<MajikSignatureRecordV3> {
        MajikSignatureRecordV3::sign_with_algorithm_policy(content, key, options, provider)
    }

    /// Verify original content against a V3 record and independently sourced signer keys.
    pub fn verify(
        content: &[u8],
        record: &MajikSignatureRecordV3,
        expected_signer: &ExpectedSignerV3,
        options: Option<&VerifyOptionsV3>,
    ) -> R<VerificationResultV3> {
        record.verify(content, expected_signer, options.and_then(|value| value.now))
    }

    /// Verify a record's digest/signatures without claiming original-content verification.
    pub fn verify_commitment(
        record: &MajikSignatureRecordV3,
        expected_signer: &ExpectedSignerV3,
        options: Option<&VerifyOptionsV3>,
    ) -> R<VerificationResultV3> {
        record.verify_commitment(expected_signer, options.and_then(|value| value.now))
    }

    /// Verify a caller-supplied digest against a V3 record.
    pub fn verify_digest(
        expected_digest: &MajikHash,
        record: &MajikSignatureRecordV3,
        expected_signer: &ExpectedSignerV3,
        options: Option<&VerifyOptionsV3>,
    ) -> R<VerificationResultV3> {
        MajikSignatureRecordV3::verify_digest(
            expected_digest,
            record,
            expected_signer,
            options.and_then(|value| value.now),
        )
    }

    /// Verify a V3 record using public keys extracted from a caller-held Majik Key.
    pub fn verify_with_key(
        content: &[u8],
        record: &MajikSignatureRecordV3,
        key: &MajikKey,
        options: Option<&VerifyOptionsV3>,
    ) -> R<VerificationResultV3> {
        let expected = Self::expected_signer_from_key(key, &record.algorithms())?;
        Self::verify(content, record, &expected, options)
    }

    /// Construct the caller-usable public-key descriptor for one Majik Key.
    ///
    /// This extracts key material and does not itself establish trust.
    pub fn expected_signer_from_key(key: &MajikKey, algorithms: &[String]) -> R<ExpectedSignerV3> {
        let resolved = SignatureHandlerRegistry::resolve(algorithms)?;
        if resolved.is_empty() {
            return Err(MajikSignatureError::validation(
                "Expected signer requires at least one algorithm",
                Some("algorithms"),
            ));
        }
        let mut keys = Vec::with_capacity(resolved.len());
        for algorithm in resolved {
            let key_id = KeyId::parse(&algorithm).ok_or_else(|| {
                MajikSignatureError::validation(
                    format!("No Majik Key identifier is registered for {algorithm}"),
                    Some("algorithms"),
                )
            })?;
            let public_key = key.get_public_key(key_id).map_err(|error| {
                MajikSignatureError::key_with_cause(
                    format!("Unable to read public key for {algorithm}"),
                    error,
                )
            })?;
            let expected_length = SignatureHandlerRegistry::require(&algorithm)?.public_key_bytes;
            if public_key.len() != expected_length {
                return Err(MajikSignatureError::key(format!(
                    "Public key for {algorithm} has an invalid length"
                )));
            }
            keys.push(SignerKeyEntryV3 { id: algorithm, public_key: bytes_to_base64(&public_key) });
        }
        keys.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(ExpectedSignerV3 { signer_id: key.fingerprint().to_string(), keys })
    }

    /// Parse and validate a V3 JSON record without trusting its embedded public keys.
    pub fn from_json(input: MajikSignatureV3JSON) -> R<MajikSignatureRecordV3> {
        MajikSignatureRecordV3::from_json(input)
    }

    /// Parse and validate a V3 deterministic-CBOR record.
    pub fn from_cbor(input: &[u8]) -> R<MajikSignatureRecordV3> {
        MajikSignatureRecordV3::from_cbor_bytes(input)
    }

    /// Rehydrate a compact V3 record using an independently sourced signer descriptor.
    pub fn from_compact(
        input: MajikSignatureCompactV3JSON,
        expected: &ExpectedSignerV3,
    ) -> R<MajikSignatureRecordV3> {
        MajikSignatureRecordV3::from_compact(input, expected)
    }

    /// Create an issuer envelope and its first signature from content bytes.
    pub fn create_envelope(
        content: &[u8],
        issuer: &MajikKey,
        options: &CreateEnvelopeV3Options,
    ) -> R<MajikSignatureEnvelopeV3> {
        crate::core::validator::CoreSignatureValidator::validate_content(content)?;
        let algorithm = options.hash_algorithm.unwrap_or(HashAlgorithmId::Sha256);
        let content_hash = MajikHash::digest(content, algorithm);
        Self::create_envelope_from_hash(&content_hash, issuer, options)
    }

    /// Create an issuer envelope from a precomputed content digest.
    pub fn create_envelope_from_hash(
        content_hash: &MajikHash,
        issuer: &MajikKey,
        options: &CreateEnvelopeV3Options,
    ) -> R<MajikSignatureEnvelopeV3> {
        if issuer.is_locked() {
            return Err(MajikSignatureError::key("MajikKey is locked. Call unlock() before signing."));
        }
        let hash_algorithm = options.hash_algorithm.unwrap_or(content_hash.alg());
        if hash_algorithm != content_hash.alg() {
            return Err(MajikSignatureError::validation(
                "The selected hash algorithm must match the supplied content digest",
                Some("hashAlgorithm"),
            ));
        }
        let requested_algorithms = options.issuer_algorithms.clone().unwrap_or_else(|| {
            DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|value| (*value).to_string()).collect()
        });
        let issuer_algorithms = SignatureHandlerRegistry::resolve(&requested_algorithms)?;
        for algorithm in &issuer_algorithms {
            let evaluation = evaluate_signature_algorithm_policy(
                &SignatureAlgorithmPolicyRequest {
                    algorithm: algorithm.clone(),
                    operation: SignatureAlgorithmOperation::Sign,
                },
                options.algorithm_policy_provider.as_deref(),
            )?;
            if !evaluation.allowed {
                return Err(MajikSignatureError::validation(
                    evaluation.reason.as_deref().unwrap_or("Issuer algorithm is not permitted for signing"),
                    Some("issuerAlgorithms"),
                ));
            }
        }
        let policy = EnvelopePolicyV3 {
            version: 3,
            issuer_signer_id: issuer.fingerprint().to_string(),
            issuer_algorithms: issuer_algorithms.clone(),
            signers: options.signers.clone(),
            algorithms: options.algorithms.clone(),
            required_signers: options.required_signers.clone(),
            quorum: options.quorum,
        };
        let envelope = MajikSignatureEnvelopeV3::empty(policy)?;
        let policy_hash = envelope.create_policy_hash(hash_algorithm)?;
        let record_options = SignOptionsV3 {
            algorithms: Some(issuer_algorithms),
            hash_algorithm: Some(hash_algorithm),
            content_type: options.content_type.clone(),
            timestamp: options.timestamp.clone(),
            valid_until: options.valid_until.clone(),
            policy_hash,
            version_chain_hash: None,
            session_context_hash: options.session_context_hash.clone(),
            previous_signature_hash: None,
        };
        let record = MajikSignatureRecordV3::sign_digest(content_hash.clone(), issuer, &record_options)?;
        envelope.with_signature(&record)
    }

    /// Append a participant signature while committing to the immediate preceding record.
    pub fn co_sign(
        content: &[u8],
        envelope: &MajikSignatureEnvelopeV3,
        signer: &MajikKey,
        options: &CoSignV3Options,
    ) -> R<MajikSignatureEnvelopeV3> {
        if envelope.is_sealed() {
            return Err(MajikSignatureError::validation("Cannot co-sign a sealed V3 envelope", Some("seal")));
        }
        if !envelope.has_authenticated_signing_order() {
            return Err(MajikSignatureError::validation(
                "Cannot extend an envelope without an authenticated predecessor chain; preserve historical evidence and create a new envelope",
                Some("signatures"),
            ));
        }
        let policy = envelope.policy();
        let algorithms = SignatureHandlerRegistry::resolve(
            options.algorithms.as_deref().unwrap_or(&policy.issuer_algorithms),
        )?;
        let expected = Self::expected_signer_from_key(signer, &algorithms)?;
        envelope.assert_can_sign(&expected, &algorithms)?;
        let hash_algorithm = options.hash_algorithm.unwrap_or(HashAlgorithmId::Sha256);
        let policy_hash_algorithm = envelope
            .signatures()
            .first()
            .ok_or_else(|| {
                MajikSignatureError::validation("Cannot co-sign an empty V3 envelope", Some("signatures"))
            })?
            .policy_hash()?
            .alg();
        let previous_signature_hash = envelope
            .signatures()
            .last()
            .ok_or_else(|| {
                MajikSignatureError::validation("V3 predecessor record is missing", Some("signatures"))
            })?
            .hash_for_chain()?;
        let sign_options = SignOptionsV3 {
            algorithms: Some(algorithms),
            hash_algorithm: Some(hash_algorithm),
            content_type: options.content_type.clone(),
            timestamp: options.timestamp.clone(),
            valid_until: options.valid_until.clone(),
            policy_hash: envelope.create_policy_hash(policy_hash_algorithm)?,
            version_chain_hash: None,
            session_context_hash: options.session_context_hash.clone(),
            previous_signature_hash: Some(previous_signature_hash),
        };
        let record = MajikSignatureRecordV3::sign_with_algorithm_policy(
            content,
            signer,
            &sign_options,
            options.algorithm_policy_provider.as_deref(),
        )?;
        envelope.with_signature(&record)
    }

    /// Verify a complete V3 envelope using caller-owned signer/trust requirements.
    pub fn verify_envelope(
        envelope: &MajikSignatureEnvelopeV3,
        options: &VerifyEnvelopeOptionsV3,
    ) -> R<EnvelopeVerificationV3> {
        envelope.verify(options)
    }

    /// Issue a request-bound V3 timestamp token.
    pub fn sign_tsa(
        request: &MajikTSARequestV3,
        key: &MajikKey,
        tsa_id: &str,
        options: &SignTSAOptionsV3,
    ) -> R<TimestampWireV3> {
        TimestampWireV3::sign(request, key, tsa_id, options)
    }

    /// Verify the TSA token attached to a V3 signature record.
    pub fn verify_tsa(
        record: &MajikSignatureRecordV3,
        options: &TSAVerificationOptionsV3,
    ) -> R<TSAVerificationResultV3> {
        record.verify_tsa(options)
    }

    /// Attach a verified TSA token to one signer record in an unsealed envelope.
    pub fn attach_tsa(
        envelope: &MajikSignatureEnvelopeV3,
        signer_id: &str,
        token: TimestampWireV3,
        options: &TSAVerificationOptionsV3,
    ) -> R<MajikSignatureEnvelopeV3> {
        if envelope.is_sealed() {
            return Err(MajikSignatureError::validation(
                "Cannot attach a TSA token after the V3 envelope has been sealed",
                Some("seal"),
            ));
        }
        let mut found = false;
        let mut signatures = Vec::with_capacity(envelope.signature_count());
        for record in envelope.signatures() {
            if record.signer_id() == signer_id {
                if found {
                    return Err(MajikSignatureError::validation(
                        "V3 signer identities must be unique",
                        Some("signerId"),
                    ));
                }
                found = true;
                signatures.push(record.with_tsa(token.clone(), options)?);
            } else {
                signatures.push(record.clone());
            }
        }
        if !found {
            return Err(MajikSignatureError::validation(
                "Signer ID is not present in the V3 envelope",
                Some("signerId"),
            ));
        }
        let mut json = envelope.to_json();
        json.alg = signatures
            .iter()
            .flat_map(MajikSignatureRecordV3::algorithms)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        json.signatures = signatures.iter().map(MajikSignatureRecordV3::to_json).collect();
        json.seal = None;
        MajikSignatureEnvelopeV3::from_json(json)
    }

    /// Create an authenticated V3 envelope snapshot seal.
    pub fn seal_envelope(
        envelope: &MajikSignatureEnvelopeV3,
        key: &MajikKey,
        options: &SealOptionsV3,
    ) -> R<MajikSignatureEnvelopeV3> {
        envelope.with_seal(key, options)
    }

    /// Verify the authenticated snapshot seal.
    pub fn verify_seal(
        envelope: &MajikSignatureEnvelopeV3,
        expected_sealer: Option<&ExpectedSignerV3>,
    ) -> SealVerificationV3 {
        envelope.verify_seal(expected_sealer)
    }

    /// Sign a file with V3 and embed the resulting envelope.
    pub fn sign_file(
        file: &[u8],
        key: &MajikKey,
        options: Option<&SignFileV3Options>,
    ) -> R<SignFileV3Result> {
        MajikSignatureEmbedV3::sign_file(file, key, options)
    }

    /// Sign a file and return its logical V3 envelope as a detached MJKSIG sidecar.
    pub fn sign_file_detached(
        file: &[u8],
        key: &MajikKey,
        options: Option<&SignFileV3Options>,
    ) -> R<SignFileDetachedV3Result> {
        MajikSignatureEmbedV3::sign_file_detached(file, key, options)
    }

    /// Verify an embedded V3 file with the caller-supplied trust requirements.
    pub fn verify_file(file: &[u8], options: Option<&VerifyFileV3Options>) -> R<FileVerificationV3> {
        MajikSignatureEmbedV3::verify_file(file, options)
    }

    /// Verify detached bytes against a V3 logical envelope or MJKSIG sidecar.
    pub fn verify_file_detached(
        file: &[u8],
        input: &EnvelopeInputV3,
        options: Option<&VerifyFileV3Options>,
    ) -> R<FileVerificationV3> {
        MajikSignatureEmbedV3::verify_file_detached(file, input, options)
    }

    /// Seal an embedded V3 file without rewriting participant records.
    pub fn seal_file(
        file: &[u8],
        key: &MajikKey,
        options: Option<&SealOptionsV3>,
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<(Vec<u8>, crate::protocol::v3::types::MultiSigEnvelopeV3JSON, String, String)> {
        MajikSignatureEmbedV3::seal_file(file, key, options, mime_type, force_fallback)
    }

    /// Verify an embedded V3 seal.
    pub fn verify_seal_file(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
        expected_sealer: Option<&ExpectedSignerV3>,
    ) -> R<SealVerificationV3> {
        MajikSignatureEmbedV3::verify_seal_file(file, mime_type, force_fallback, expected_sealer)
    }

    /// Extract a V3 envelope from a supported file.
    pub fn extract_envelope(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<(Option<MajikSignatureEnvelopeV3>, String, String)> {
        MajikSignatureEmbedV3::extract_envelope(file, mime_type, force_fallback)
    }

    /// Attach a verified TSA token to a signer record in an embedded unsealed V3 envelope.
    pub fn attach_tsa_file(
        file: &[u8],
        signer_id: &str,
        token: TimestampWireV3,
        options: &TSAVerificationOptionsV3,
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<(Vec<u8>, crate::protocol::v3::types::MultiSigEnvelopeV3JSON, String, String)> {
        MajikSignatureEmbedV3::attach_tsa_file(file, signer_id, token, options, mime_type, force_fallback)
    }
}

impl crate::protocol::protocol_handler::ProtocolHandler for MajikSignatureV3 {
    type Signature = MajikSignatureRecordV3;
    type SignatureJson = MajikSignatureV3JSON;
    type SignOptions = SignOptionsV3;
    type Signer = ExpectedSignerV3;
    type ExpectedSigner = ExpectedSignerV3;
    type Verification = VerificationResultV3;

    const VERSION: ProtocolVersion = ProtocolVersion::V3;

    fn sign(
        &self,
        input: crate::protocol::protocol_handler::ProtocolSignInput<'_, Self::SignOptions>,
    ) -> R<Self::Signature> {
        let options = input.options.ok_or_else(|| {
            MajikSignatureError::validation(
                "V3 signing requires an explicit issuer policy commitment",
                Some("options"),
            )
        })?;
        MajikSignatureRecordV3::sign(input.content, input.key, options)
    }

    fn sign_stream(
        &self,
        input: crate::protocol::protocol_handler::ProtocolSignStreamInput<'_, '_, Self::SignOptions>,
    ) -> R<Self::Signature> {
        let options = input.options.ok_or_else(|| {
            MajikSignatureError::validation(
                "V3 streaming signing requires an explicit issuer policy commitment",
                Some("options"),
            )
        })?;
        let algorithm = options.hash_algorithm.unwrap_or(HashAlgorithmId::Sha256);
        let hashed = crate::core::hash::streaming::hash_reader_with_algorithm(
            input.reader,
            algorithm,
            input.streaming,
        )?;
        MajikSignatureRecordV3::sign_digest(hashed.hash, input.key, options)
    }

    fn parse_json(&self, input: Self::SignatureJson) -> R<Self::Signature> {
        MajikSignatureRecordV3::from_json(input)
    }

    fn expected_signer_from_key(
        &self,
        input: crate::protocol::protocol_handler::ProtocolExpectedSignerInput<'_>,
    ) -> R<Self::ExpectedSigner> {
        let algorithms = DEFAULT_SIGNATURE_ALGORITHMS.iter()
            .map(|algorithm| (*algorithm).to_string()).collect::<Vec<_>>();
        Self::expected_signer_from_key(input.key, &algorithms)
    }

    fn verify(
        &self,
        input: crate::protocol::protocol_handler::ProtocolVerifyInput<
            '_,
            Self::Signature,
            Self::Signer,
        >,
    ) -> R<Self::Verification> {
        input.signature.verify(input.content, input.signer, input.now)
    }

    fn verify_stream(
        &self,
        input: crate::protocol::protocol_handler::ProtocolVerifyStreamInput<
            '_,
            '_,
            Self::Signature,
            Self::Signer,
        >,
    ) -> R<Self::Verification> {
        let algorithm = input.signature.content_hash()?.alg();
        let hashed = crate::core::hash::streaming::hash_reader_with_algorithm(
            input.reader,
            algorithm,
            input.streaming,
        )?;
        MajikSignatureRecordV3::verify_digest(
            &hashed.hash,
            input.signature,
            input.signer,
            input.now,
        )
    }
}
