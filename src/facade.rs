//! Default V3-first public facade with explicit V1/V2 compatibility namespaces.

use std::io::Read;

use majik_key::MajikKey;

use crate::core::errors::MajikSignatureResult;
use crate::core::hash::streaming::{hash_reader_with_algorithm, StreamingHashOptions};
use crate::core::hash::{HashAlgorithmId, MajikHash};
use crate::protocol::v3::embed::{
    EnvelopeInputV3, FileVerificationV3, SignFileDetachedV3Result, SignFileV3Options, SignFileV3Result,
    VerifyFileV3Options,
};
use crate::protocol::v3::envelope::MajikSignatureEnvelopeV3;
use crate::protocol::v3::handler::{CoSignV3Options, CreateEnvelopeV3Options, MajikSignatureV3};
use crate::protocol::v3::signature::MajikSignatureRecordV3;
use crate::protocol::v3::types::{
    EnvelopePolicyV3, ExpectedSignerV3, MajikSignatureV3JSON, SealOptionsV3, SealVerificationV3,
    SignOptionsV3, TSAVerificationOptionsV3, TSAVerificationResultV3, VerificationResultV3,
    VerifyEnvelopeOptionsV3, VerifyOptionsV3,
};

/// Default public signing facade. New operations use logical protocol V3.
pub struct MajikSignature;

impl MajikSignature {
    /// Logical protocol version used by new crate-root operations.
    pub const CURRENT_PROTOCOL_VERSION: u8 = 3;

    /// Return the default logical protocol version for new operations.
    pub const fn default_protocol_version() -> crate::core::implementations::ProtocolVersion {
        crate::core::implementations::ProtocolVersion::V3
    }

    /// Sign raw message bytes with one algorithm registered by this Rust build.
    ///
    /// This primitive API does not create a V3 record, policy commitment, or
    /// content digest. Use the versioned record APIs when protocol evidence is
    /// required. The supplied Majik Key must contain the selected signature key.
    pub fn sign_bytes(
        message: &[u8],
        key: &MajikKey,
        algorithm: &str,
    ) -> MajikSignatureResult<Vec<u8>> {
        Self::sign_bytes_with_context(message, key, algorithm, &[])
    }

    /// Sign raw message bytes with an optional algorithm-specific context.
    ///
    /// Non-empty contexts are accepted only by ML-DSA, SLH-DSA, and RFC 10073
    /// composite handlers. Composite contexts are passed as bytes without text
    /// normalization.
    pub fn sign_bytes_with_context(
        message: &[u8],
        key: &MajikKey,
        algorithm: &str,
        context: &[u8],
    ) -> MajikSignatureResult<Vec<u8>> {
        crate::core::signature::SignatureHandlerRegistry::require(algorithm)?;
        let key_id = majik_key::KeyId::parse(algorithm).ok_or_else(|| {
            crate::core::errors::MajikSignatureError::validation(
                format!("No Majik Key identifier is registered for {algorithm}"),
                Some("algorithm"),
            )
        })?;
        let adapter = crate::core::signature::MajikKeySignatureAdapter::new(key);
        let private_key = adapter.private_key(key_id)?;
        crate::core::signature::SignatureValidator::validate_private_key(
            algorithm,
            &private_key,
            "privateKey",
        )?;
        crate::core::signature::MajikSignatureHandler::sign_with_context(
            algorithm,
            message,
            &private_key,
            context,
        )
    }

    /// Return the public key for a registered signature algorithm from a Majik Key.
    ///
    /// Public-key extraction does not establish signer identity or trust.
    pub fn public_key_from_majik_key(
        key: &MajikKey,
        algorithm: &str,
    ) -> MajikSignatureResult<Vec<u8>> {
        crate::core::signature::SignatureHandlerRegistry::require(algorithm)?;
        let key_id = majik_key::KeyId::parse(algorithm).ok_or_else(|| {
            crate::core::errors::MajikSignatureError::validation(
                format!("No Majik Key identifier is registered for {algorithm}"),
                Some("algorithm"),
            )
        })?;
        let adapter = crate::core::signature::MajikKeySignatureAdapter::new(key);
        let public_key = adapter.public_key(key_id)?;
        crate::core::signature::SignatureValidator::validate_public_key_bytes(
            algorithm,
            &public_key,
            "publicKey",
        )
    }

    /// Verify raw message bytes using a caller-supplied public key and registered algorithm.
    ///
    /// This primitive API does not establish signer identity. The application is
    /// responsible for sourcing and trusting the public key independently.
    pub fn verify_bytes(
        message: &[u8],
        signature: &[u8],
        public_key: &[u8],
        algorithm: &str,
    ) -> MajikSignatureResult<bool> {
        Self::verify_bytes_with_context(message, signature, public_key, algorithm, &[])
    }

    /// Verify raw message bytes with an optional algorithm-specific context.
    pub fn verify_bytes_with_context(
        message: &[u8],
        signature: &[u8],
        public_key: &[u8],
        algorithm: &str,
        context: &[u8],
    ) -> MajikSignatureResult<bool> {
        crate::core::signature::SignatureHandlerRegistry::require(algorithm)?;
        let public_key = crate::core::signature::SignatureValidator::validate_public_key_bytes(
            algorithm,
            public_key,
            "publicKey",
        )?;
        let signature = crate::core::signature::SignatureValidator::validate_signature_bytes(
            algorithm,
            signature,
            "signature",
        )?;
        crate::core::signature::MajikSignatureHandler::verify_with_context(
            algorithm,
            message,
            &signature,
            &public_key,
            context,
        )
    }

    /// Sign content using the V3 signature-record protocol and an explicit policy hash.
    pub fn sign(
        content: &[u8],
        key: &MajikKey,
        options: &SignOptionsV3,
    ) -> MajikSignatureResult<MajikSignatureRecordV3> {
        MajikSignatureV3::sign(content, key, options)
    }

    /// Sign a reader with V3 without materializing the complete content.
    pub fn sign_stream<Rd: Read>(
        reader: &mut Rd,
        key: &MajikKey,
        options: &SignOptionsV3,
        streaming: &mut StreamingHashOptions<'_>,
    ) -> MajikSignatureResult<MajikSignatureRecordV3> {
        let algorithm = options.hash_algorithm.unwrap_or(HashAlgorithmId::Sha256);
        let hashed = hash_reader_with_algorithm(reader, algorithm, streaming)?;
        MajikSignatureRecordV3::sign_digest(hashed.hash, key, options)
    }

    /// Verify a V3 record against its original content and independently sourced signer keys.
    pub fn verify(
        record: &MajikSignatureRecordV3,
        content: &[u8],
        expected_signer: &ExpectedSignerV3,
        options: Option<&VerifyOptionsV3>,
    ) -> MajikSignatureResult<VerificationResultV3> {
        MajikSignatureV3::verify(content, record, expected_signer, options)
    }

    /// Verify a reader against a V3 record without retaining the complete content.
    pub fn verify_stream<Rd: Read>(
        reader: &mut Rd,
        record: &MajikSignatureRecordV3,
        expected_signer: &ExpectedSignerV3,
        options: Option<&VerifyOptionsV3>,
        streaming: &mut StreamingHashOptions<'_>,
    ) -> MajikSignatureResult<VerificationResultV3> {
        let algorithm = record.content_hash()?.alg();
        let hashed = hash_reader_with_algorithm(reader, algorithm, streaming)?;
        MajikSignatureRecordV3::verify_digest(
            &hashed.hash,
            record,
            expected_signer,
            options.and_then(|value| value.now),
        )
    }

    /// Verify a V3 commitment without claiming that original content was checked.
    pub fn verify_commitment(
        record: &MajikSignatureRecordV3,
        expected_signer: &ExpectedSignerV3,
        options: Option<&VerifyOptionsV3>,
    ) -> MajikSignatureResult<VerificationResultV3> {
        MajikSignatureV3::verify_commitment(record, expected_signer, options)
    }

    /// Verify a supplied digest against a V3 record.
    pub fn verify_digest(
        digest: &MajikHash,
        record: &MajikSignatureRecordV3,
        expected_signer: &ExpectedSignerV3,
        options: Option<&VerifyOptionsV3>,
    ) -> MajikSignatureResult<VerificationResultV3> {
        MajikSignatureV3::verify_digest(digest, record, expected_signer, options)
    }

    /// Construct a caller-usable signer descriptor using the default V3 algorithm profile.
    ///
    /// Extracting public keys does not establish trust; the application chooses how to trust this descriptor.
    pub fn expected_signer_from_key(key: &MajikKey) -> MajikSignatureResult<ExpectedSignerV3> {
        let algorithms = crate::core::signature::DEFAULT_SIGNATURE_ALGORITHMS
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        MajikSignatureV3::expected_signer_from_key(key, &algorithms)
    }

    /// Construct a caller-usable signer descriptor for a selected algorithm set.
    pub fn expected_signer_from_key_with_algorithms(
        key: &MajikKey,
        algorithms: &[String],
    ) -> MajikSignatureResult<ExpectedSignerV3> {
        MajikSignatureV3::expected_signer_from_key(key, algorithms)
    }

    /// Parse and structurally validate a V3 JSON signature record.
    pub fn from_json(input: MajikSignatureV3JSON) -> MajikSignatureResult<MajikSignatureRecordV3> {
        MajikSignatureV3::from_json(input)
    }

    /// Parse and structurally validate a V3 deterministic-CBOR signature record.
    pub fn from_cbor(input: &[u8]) -> MajikSignatureResult<MajikSignatureRecordV3> {
        MajikSignatureV3::from_cbor(input)
    }

    /// Create an empty V3 envelope from a canonical issuer policy.
    pub fn create_envelope(policy: EnvelopePolicyV3) -> MajikSignatureResult<MajikSignatureEnvelopeV3> {
        MajikSignatureEnvelopeV3::empty(policy)
    }

    /// Create a V3 envelope and first issuer signature in one operation.
    pub fn create_issuer_envelope(
        content: &[u8],
        issuer: &MajikKey,
        options: &CreateEnvelopeV3Options,
    ) -> MajikSignatureResult<MajikSignatureEnvelopeV3> {
        MajikSignatureV3::create_envelope(content, issuer, options)
    }

    /// Append an authorized V3 participant signature with an immediate-predecessor commitment.
    pub fn co_sign(
        content: &[u8],
        envelope: &MajikSignatureEnvelopeV3,
        signer: &MajikKey,
        options: &CoSignV3Options,
    ) -> MajikSignatureResult<MajikSignatureEnvelopeV3> {
        MajikSignatureV3::co_sign(content, envelope, signer, options)
    }

    /// Verify a complete V3 envelope under caller-supplied trust and policy requirements.
    pub fn verify_envelope(
        envelope: &MajikSignatureEnvelopeV3,
        options: &VerifyEnvelopeOptionsV3,
    ) -> MajikSignatureResult<crate::protocol::v3::types::EnvelopeVerificationV3> {
        MajikSignatureV3::verify_envelope(envelope, options)
    }

    /// Create an authenticated snapshot seal for a V3 envelope.
    pub fn seal_envelope(
        envelope: &MajikSignatureEnvelopeV3,
        sealer: &MajikKey,
        options: &SealOptionsV3,
    ) -> MajikSignatureResult<MajikSignatureEnvelopeV3> {
        MajikSignatureV3::seal_envelope(envelope, sealer, options)
    }

    /// Verify the authenticated snapshot seal on a V3 envelope.
    pub fn verify_seal(
        envelope: &MajikSignatureEnvelopeV3,
        expected_sealer: Option<&ExpectedSignerV3>,
    ) -> SealVerificationV3 {
        MajikSignatureV3::verify_seal(envelope, expected_sealer)
    }

    /// Sign a file and embed a V3 envelope.
    pub fn sign_file(
        file: &[u8],
        key: &MajikKey,
        options: Option<&SignFileV3Options>,
    ) -> MajikSignatureResult<SignFileV3Result> {
        MajikSignatureV3::sign_file(file, key, options)
    }

    /// Sign a file and return detached MJKSIG evidence.
    pub fn sign_file_detached(
        file: &[u8],
        key: &MajikKey,
        options: Option<&SignFileV3Options>,
    ) -> MajikSignatureResult<SignFileDetachedV3Result> {
        MajikSignatureV3::sign_file_detached(file, key, options)
    }

    /// Verify an embedded V3-signed file.
    pub fn verify_file(
        file: &[u8],
        options: Option<&VerifyFileV3Options>,
    ) -> MajikSignatureResult<FileVerificationV3> {
        MajikSignatureV3::verify_file(file, options)
    }

    /// Verify file bytes against an explicit V3 JSON/envelope/MJKSIG input.
    pub fn verify_file_detached(
        file: &[u8],
        envelope: &EnvelopeInputV3,
        options: Option<&VerifyFileV3Options>,
    ) -> MajikSignatureResult<FileVerificationV3> {
        MajikSignatureV3::verify_file_detached(file, envelope, options)
    }

    /// Seal the V3 envelope embedded in a file.
    pub fn seal_file(
        file: &[u8],
        key: &MajikKey,
        options: Option<&SealOptionsV3>,
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> MajikSignatureResult<(Vec<u8>, crate::protocol::v3::types::MultiSigEnvelopeV3JSON, String, String)>
    {
        MajikSignatureV3::seal_file(file, key, options, mime_type, force_fallback)
    }

    /// Verify the seal inside an embedded V3 envelope.
    pub fn verify_seal_file(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
        expected_sealer: Option<&ExpectedSignerV3>,
    ) -> MajikSignatureResult<SealVerificationV3> {
        MajikSignatureV3::verify_seal_file(file, mime_type, force_fallback, expected_sealer)
    }

    /// Compute the default SHA-256 policy commitment for a V3 envelope.
    pub fn policy_hash(envelope: &MajikSignatureEnvelopeV3) -> MajikSignatureResult<MajikHash> {
        envelope.create_policy_hash(HashAlgorithmId::Sha256)
    }

    /// Build the typed registry of available logical protocol implementations.
    pub fn implementation_registry() -> crate::core::implementations::ProtocolImplementationRegistry {
        crate::core::implementations::ProtocolImplementationRegistry::with_builtin_descriptors()
    }

    /// Build and verify results for a timestamp token already attached to one record.
    pub fn verify_tsa(
        record: &MajikSignatureRecordV3,
        options: &TSAVerificationOptionsV3,
    ) -> MajikSignatureResult<TSAVerificationResultV3> {
        MajikSignatureV3::verify_tsa(record, options)
    }
}

/// Explicit historical V1 compatibility namespace.
pub mod v1_compatibility {
    pub use crate::protocol::v1::*;
}

/// Explicit historical V2 compatibility namespace.
pub mod v2_compatibility {
    pub use crate::protocol::v2::*;
}
