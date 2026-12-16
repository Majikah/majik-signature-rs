//! Stable V2-first public signature facade, matching `majik-signature.ts`.
//!
//! New unsigned signing operations default to V2. Parsing and verification
//! dispatch only from the explicitly declared record version; an invalid V2
//! record is never retried as V1. The older V1 record type remains available
//! through `protocol::v1` and the historical crate-root exports.

use ciborium::value::Value as CborValue;
use jiff::Timestamp;
use majik_key::MajikKey;
use serde_json::Value;
use std::io::Read;

use crate::core::cbor::{decode_cbor, signature_from_cbor};
use crate::core::constants::{MAX_CBOR_INPUT_BYTES, MAX_SIGNATURE_RECORD_JSON_BYTES};
use crate::core::hash::streaming::StreamingHashOptions;
use crate::core::hash::{HashAlgorithmId, MajikHash};

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::protocol::v1::handler::MajikSignatureV1;
use crate::protocol::v1::signature::MajikSignature as MajikSignatureV1Record;
use crate::protocol::v1::types::{
    MajikSignatureCompactJSON, MajikSignatureJSON, MajikSignerPublicKeys, SignOptions as SignOptionsV1,
    RevisionCommitmentResult, VerificationResult as VerificationResultV1,
};
use crate::protocol::v2::batch::{
    BatchFileInputV2, BatchSignOptionsV2, BatchSignResultV2, BatchStreamingOptionsV2,
    BatchStreamingVerifyOptionsV2, BatchVerifyInputV2, BatchVerifyOptionsV2, BatchVerifySummaryV2,
    FileVerifyResultV2, MajikSignatureBatchV2, StreamingBatchFileInputV2, StreamingBatchVerifyInputV2,
};
use crate::protocol::v2::embed::{
    EnvelopeInputV2, FileVerificationV2, MajikSignatureEmbedV2, SignFileDetachedV2Result, SignFileV2Options,
    SignFileV2Result, VerifyFileV2Options,
};
use crate::protocol::v2::handler::MajikSignatureV2;
use crate::protocol::v2::session::SessionFileSignResultV2;
use crate::protocol::v2::signature::{signature_cbor_value_to_json, MajikSignatureRecordV2};
use crate::protocol::v2::types::{
    ExpectedSignerV2, MajikSignatureCompactV2JSON, MajikSignatureV2JSON, MajikTimestampV2, MajikTsaRequestV2,
    MultiSigEnvelopeV2JSON, SessionFileSignOptionsV2, SessionFileVerificationResultV2,
    SessionFileVerifyOptionsV2, SignOptionsV2, SignTsaOptionsV2, TsaIdentityV2, TsaVerificationResultV2,
    RevisionCommitmentResultV2, VerificationResultV2,
};

type R<T> = MajikSignatureResult<T>;

/// A validated V1 or V2 signature record selected from its declared version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MajikSignatureRecordInput {
    /// Legacy fixed-field hybrid signature record.
    V1(MajikSignatureV1Record),
    /// Current algorithm-tagged signature record.
    V2(MajikSignatureRecordV2),
}

impl MajikSignatureRecordInput {
    /// Return the declared logical signature schema version.
    pub fn version(&self) -> u8 {
        match self {
            Self::V1(_) => 1,
            Self::V2(_) => 2,
        }
    }
}

/// Caller-supplied trusted signer material for the matching protocol version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpectedSignerInput {
    /// Fixed Ed25519 + ML-DSA-87 trusted keys for V1.
    V1(MajikSignerPublicKeys),
    /// Algorithm-tagged trusted key set for V2.
    V2(ExpectedSignerV2),
}

/// Digest input for version-aware commitment verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureDigestInput {
    /// Legacy V1 Base64 SHA-256 digest.
    V1(String),
    /// Algorithm-tagged V2 digest.
    V2(MajikHash),
}

/// Result from version-aware signature-commitment verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitmentVerificationOutput {
    /// Legacy V1 commitment result.
    V1(RevisionCommitmentResult),
    /// Current V2 cryptographic commitment result.
    V2(VerificationResultV2),
}

/// Result from version-aware digest verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigestVerificationOutput {
    /// Legacy V1 digest result.
    V1(RevisionCommitmentResult),
    /// Current V2 digest result explicitly marked commitment-only.
    V2(RevisionCommitmentResultV2),
}

/// Version-specific verification result returned by the facade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationOutput {
    /// Result from the legacy V1 verifier.
    V1(VerificationResultV1),
    /// Result from the current V2 verifier.
    V2(VerificationResultV2),
}

/// A version-tagged compact record accepted by the root facade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MajikCompactSignatureInput {
    /// Legacy V1 compact signature without embedded signer keys.
    V1(MajikSignatureCompactJSON),
    /// Current V2 algorithm-agile compact signature.
    V2(MajikSignatureCompactV2JSON),
}

/// Trusted key material required to rehydrate or verify a compact record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpectedCompactSignerInput {
    /// Legacy V1 Ed25519 and ML-DSA-87 public keys.
    V1(MajikSignerPublicKeys),
    /// Complete, algorithm-tagged V2 trusted key set.
    V2(ExpectedSignerV2),
}

/// Static-only V2-first signature API.
///
/// Use `MajikSignature::sign` for current V2 signing. Call `sign_v1` only
/// when a workflow explicitly requires a legacy V1 record. The `V1` and
/// `V2` handler constants expose the lower-level versioned implementations.
pub struct MajikSignature;

impl MajikSignature {
    /// Default logical protocol used by unsuffixed signing operations.
    pub const CURRENT_PROTOCOL_VERSION: u8 = 2;
    /// Explicit legacy handler for compatibility workflows.
    pub const V1: MajikSignatureV1 = MajikSignatureV1;
    /// Explicit current handler for algorithm-agile signing.
    pub const V2: MajikSignatureV2 = MajikSignatureV2;

    /// Sign content using the default V2 protocol.
    pub fn sign(
        content: &[u8],
        key: &MajikKey,
        options: Option<&SignOptionsV2>,
    ) -> R<MajikSignatureRecordV2> {
        Self::V2.sign(content, key, options)
    }

    /// Sign a reader with the current V2 protocol without materializing the full content.
    pub fn sign_stream<Rd: Read>(
        reader: &mut Rd,
        key: &MajikKey,
        options: Option<&SignOptionsV2>,
        streaming: &mut StreamingHashOptions<'_>,
    ) -> R<MajikSignatureRecordV2> {
        Self::V2.sign_stream(reader, key, options, streaming)
    }

    /// Explicitly create a legacy V1 signature record.
    pub fn sign_v1(
        content: &[u8],
        key: &MajikKey,
        options: Option<&SignOptionsV1>,
    ) -> R<MajikSignatureV1Record> {
        MajikSignatureV1Record::sign(content, key, options)
    }

    /// Parse and validate a V1 or V2 JSON signature by its declared version.
    ///
    /// This is structural parsing only. It does not establish signer trust or
    /// perform cryptographic verification.
    pub fn from_json_value(value: &Value) -> R<MajikSignatureRecordInput> {
        let version =
            value.as_object().and_then(|object| object.get("version")).and_then(Value::as_u64).ok_or_else(
                || MajikSignatureError::validation("Signature schema version is required", Some("version")),
            )?;

        match version {
            1 => Ok(MajikSignatureRecordInput::V1(MajikSignatureV1Record::from_json_value(value)?)),
            2 => {
                let json: MajikSignatureV2JSON = serde_json::from_value(value.clone()).map_err(|error| {
                    MajikSignatureError::serialization_with_cause(
                        "Failed to parse V2 signature record JSON",
                        error,
                    )
                })?;
                Ok(MajikSignatureRecordInput::V2(MajikSignatureRecordV2::from_json(json)?))
            }
            other => Err(MajikSignatureError::validation(
                format!("Unsupported signature schema version: {other}"),
                Some("version"),
            )),
        }
    }

    /// Verify a parsed record only against the matching version of trusted keys.
    ///
    /// A V1 record paired with V2 keys (or the reverse) is rejected. Failed V2
    /// parsing or verification is never downgraded to V1.
    pub fn verify(
        content: &[u8],
        signature: &MajikSignatureRecordInput,
        expected_signer: &ExpectedSignerInput,
        now: Option<Timestamp>,
    ) -> R<VerificationOutput> {
        match (signature, expected_signer) {
            (MajikSignatureRecordInput::V1(record), ExpectedSignerInput::V1(keys)) => {
                MajikSignatureV1Record::verify(content, record, keys, now).map(VerificationOutput::V1)
            }
            (MajikSignatureRecordInput::V2(record), ExpectedSignerInput::V2(keys)) => {
                record.verify(content, keys, now).map(VerificationOutput::V2)
            }
            (MajikSignatureRecordInput::V1(_), ExpectedSignerInput::V2(_)) => {
                Err(MajikSignatureError::validation(
                    "V1 signature records require V1 trusted public keys",
                    Some("expectedSigner"),
                ))
            }
            (MajikSignatureRecordInput::V2(_), ExpectedSignerInput::V1(_)) => {
                Err(MajikSignatureError::validation(
                    "V2 signature records require an algorithm-tagged V2 trusted signer",
                    Some("expectedSigner"),
                ))
            }
        }
    }

    /// Verify a versioned record against a reader using its matching trusted-key model.
    pub fn verify_stream<Rd: Read>(
        reader: &mut Rd,
        signature: &MajikSignatureRecordInput,
        expected_signer: &ExpectedSignerInput,
        now: Option<Timestamp>,
        streaming: &mut StreamingHashOptions<'_>,
    ) -> R<VerificationOutput> {
        match (signature, expected_signer) {
            (MajikSignatureRecordInput::V1(record), ExpectedSignerInput::V1(keys)) => {
                MajikSignatureV1Record::verify_reader_with_options(reader, record, keys, now, streaming)
                    .map(VerificationOutput::V1)
            }
            (MajikSignatureRecordInput::V2(record), ExpectedSignerInput::V2(keys)) => {
                record.verify_reader_with_options(reader, keys, now, streaming).map(VerificationOutput::V2)
            }
            (MajikSignatureRecordInput::V1(_), ExpectedSignerInput::V2(_)) => {
                Err(MajikSignatureError::validation(
                    "V1 signature records require V1 trusted public keys",
                    Some("expectedSigner"),
                ))
            }
            (MajikSignatureRecordInput::V2(_), ExpectedSignerInput::V1(_)) => {
                Err(MajikSignatureError::validation(
                    "V2 signature records require an algorithm-tagged V2 trusted signer",
                    Some("expectedSigner"),
                ))
            }
        }
    }

    /// Return the declared protocol version of a parsed root-facade record.
    pub fn get_protocol_version(signature: &MajikSignatureRecordInput) -> u8 {
        signature.version()
    }

    /// Verify a signature commitment using trusted keys selected by the record version.
    ///
    /// This verifies the signature over its canonical commitment, not the original
    /// content bytes. Use verify or a file verifier when the content is available.
    pub fn verify_commitment(
        signature: &MajikSignatureRecordInput,
        expected_signer: &ExpectedSignerInput,
        now: Option<Timestamp>,
    ) -> R<CommitmentVerificationOutput> {
        match (signature, expected_signer) {
            (MajikSignatureRecordInput::V1(record), ExpectedSignerInput::V1(keys)) => {
                MajikSignatureV1Record::verify_commitment(record, keys, now)
                    .map(CommitmentVerificationOutput::V1)
            }
            (MajikSignatureRecordInput::V2(record), ExpectedSignerInput::V2(keys)) => {
                record.verify_commitment(keys, now).map(CommitmentVerificationOutput::V2)
            }
            (MajikSignatureRecordInput::V1(_), ExpectedSignerInput::V2(_)) => Err(
                MajikSignatureError::validation(
                    "V1 commitment verification requires V1 trusted public keys",
                    Some("expectedSigner"),
                ),
            ),
            (MajikSignatureRecordInput::V2(_), ExpectedSignerInput::V1(_)) => Err(
                MajikSignatureError::validation(
                    "V2 commitment verification requires an algorithm-tagged V2 trusted signer",
                    Some("expectedSigner"),
                ),
            ),
        }
    }

    /// Verify a signed digest using the digest representation required by its record version.
    ///
    /// V1 accepts its legacy Base64 SHA-256 digest and optional session-context
    /// commitment. V2 accepts an algorithm-tagged MajikHash and returns an
    /// explicitly commitment-only result.
    pub fn verify_digest_versioned(
        expected_digest: &SignatureDigestInput,
        signature: &MajikSignatureRecordInput,
        expected_signer: &ExpectedSignerInput,
        expected_session_context_hash: Option<&str>,
        now: Option<Timestamp>,
    ) -> R<DigestVerificationOutput> {
        match (expected_digest, signature, expected_signer) {
            (
                SignatureDigestInput::V1(digest),
                MajikSignatureRecordInput::V1(record),
                ExpectedSignerInput::V1(keys),
            ) => MajikSignatureV1Record::verify_digest(
                digest,
                record,
                keys,
                expected_session_context_hash,
                now,
            )
            .map(DigestVerificationOutput::V1),
            (
                SignatureDigestInput::V2(digest),
                MajikSignatureRecordInput::V2(record),
                ExpectedSignerInput::V2(keys),
            ) => {
                let verification = MajikSignatureRecordV2::verify_digest(
                    digest,
                    record,
                    keys,
                    now,
                )?;
                Ok(DigestVerificationOutput::V2(RevisionCommitmentResultV2 {
                    verification,
                    commitment_only: true,
                    revision_version: None,
                }))
            }
            (SignatureDigestInput::V1(_), MajikSignatureRecordInput::V2(_), _) => Err(
                MajikSignatureError::validation(
                    "V2 digest verification requires an algorithm-tagged MajikHash",
                    Some("expectedContentHash"),
                ),
            ),
            (SignatureDigestInput::V2(_), MajikSignatureRecordInput::V1(_), _) => Err(
                MajikSignatureError::validation(
                    "V1 digest verification requires a Base64 SHA-256 digest string",
                    Some("expectedContentHash"),
                ),
            ),
            (_, MajikSignatureRecordInput::V1(_), ExpectedSignerInput::V2(_)) => Err(
                MajikSignatureError::validation(
                    "V1 digest verification requires V1 trusted public keys",
                    Some("expectedSigner"),
                ),
            ),
            (_, MajikSignatureRecordInput::V2(_), ExpectedSignerInput::V1(_)) => Err(
                MajikSignatureError::validation(
                    "V2 digest verification requires an algorithm-tagged V2 trusted signer",
                    Some("expectedSigner"),
                ),
            ),
        }
    }

    /// Verify content using public signing keys obtained from a caller-held MajikKey.
    ///
    /// V2 key selection follows the algorithms recorded in the signature, rather
    /// than assuming that every signature uses the default profile.
    pub fn verify_with_key(
        content: &[u8],
        signature: &MajikSignatureRecordInput,
        key: &MajikKey,
    ) -> R<VerificationOutput> {
        match signature {
            MajikSignatureRecordInput::V1(record) => {
                MajikSignatureV1Record::verify_with_key(content, record, key)
                    .map(VerificationOutput::V1)
            }
            MajikSignatureRecordInput::V2(record) => {
                let algorithms = record.algorithms();
                let expected_signer = ExpectedSignerV2::from_majik_key(key, &algorithms)?;
                record.verify(content, &expected_signer, None).map(VerificationOutput::V2)
            }
        }
    }

    /// Decode a canonical Base64-encoded JSON record and dispatch by its declared version.
    pub fn deserialize(input: &str) -> R<MajikSignatureRecordInput> {
        if input.is_empty() {
            return Err(MajikSignatureError::validation(
                "Serialized signature must be a non-empty Base64 string",
                Some("serialized"),
            ));
        }
        let maximum_encoded_length = MAX_SIGNATURE_RECORD_JSON_BYTES.div_ceil(3) * 4;
        if input.len() > maximum_encoded_length {
            return Err(MajikSignatureError::validation(
                format!(
                    "Serialized signature exceeds the maximum supported size of {MAX_SIGNATURE_RECORD_JSON_BYTES} bytes"
                ),
                Some("serialized"),
            ));
        }
        let bytes = crate::core::hash::base64_to_bytes(input)?;
        if crate::core::hash::bytes_to_base64(&bytes) != input {
            return Err(MajikSignatureError::validation(
                "Serialized signature must use canonical Base64 encoding",
                Some("serialized"),
            ));
        }
        if bytes.len() > MAX_SIGNATURE_RECORD_JSON_BYTES {
            return Err(MajikSignatureError::validation(
                format!(
                    "Serialized signature exceeds the maximum supported size of {MAX_SIGNATURE_RECORD_JSON_BYTES} bytes"
                ),
                Some("serialized"),
            ));
        }
        let json = std::str::from_utf8(&bytes).map_err(|error| {
            MajikSignatureError::serialization_with_cause(
                "Serialized signature is not valid UTF-8",
                error,
            )
        })?;
        Self::from_json_str(json)
    }

    /// Decode one CBOR signature record, inspect its declared schema once, and
    /// dispatch the already-decoded model to the matching protocol adapter.
    pub fn from_cbor(input: &[u8]) -> R<MajikSignatureRecordInput> {
        if input.is_empty() || input.len() > MAX_CBOR_INPUT_BYTES {
            return Err(MajikSignatureError::serialization(
                "Signature CBOR is empty or exceeds the configured input size limit",
            ));
        }
        let value = decode_cbor(input).map_err(|error| {
            MajikSignatureError::serialization_with_cause(
                "Malformed signature CBOR",
                error,
            )
        })?;
        let version = match &value {
            CborValue::Map(fields) => fields.iter().find_map(|(key, value)| match (key, value) {
                (CborValue::Text(name), CborValue::Integer(number)) if name == "version" => {
                    Some(i128::from(*number))
                }
                _ => None,
            }),
            _ => None,
        };
        match version {
            Some(1) => {
                let json = signature_from_cbor(&value).map_err(|error| {
                    MajikSignatureError::serialization_with_cause(
                        "Malformed V1 signature CBOR",
                        error,
                    )
                })?;
                MajikSignatureV1Record::from_json(&json).map(MajikSignatureRecordInput::V1)
            }
            Some(2) => {
                let json = signature_cbor_value_to_json(&value, 0)?;
                MajikSignatureRecordV2::from_json(json).map(MajikSignatureRecordInput::V2)
            }
            Some(version) => Err(MajikSignatureError::validation(
                format!("Unsupported signature schema version: {version}"),
                Some("version"),
            )),
            None => Err(MajikSignatureError::validation(
                "Signature schema version is required",
                Some("version"),
            )),
        }
    }

    /// Parse a typed V1 JSON model explicitly.
    pub fn from_v1_json(json: &MajikSignatureJSON) -> R<MajikSignatureV1Record> {
        MajikSignatureV1Record::from_json(json)
    }

    /// Parse a typed V2 JSON model explicitly.
    pub fn from_v2_json(json: MajikSignatureV2JSON) -> R<MajikSignatureRecordV2> {
        MajikSignatureRecordV2::from_json(json)
    }

    /// Sign a precomputed algorithm-tagged digest using the default V2 protocol.
    pub fn sign_hash(
        hash: MajikHash,
        key: &MajikKey,
        options: Option<&SignOptionsV2>,
    ) -> R<MajikSignatureRecordV2> {
        MajikSignatureRecordV2::sign_hash(hash, key, options)
    }

    /// Verify a signed digest commitment against independent signer trust.
    pub fn verify_digest(
        digest: &MajikHash,
        signature: &MajikSignatureRecordV2,
        expected_signer: &ExpectedSignerV2,
        now: Option<Timestamp>,
    ) -> R<VerificationResultV2> {
        MajikSignatureRecordV2::verify_digest(digest, signature, expected_signer, now)
    }

    /// Derive the default V2 trusted-signer key set from a Majik Key.
    ///
    /// The returned key set is a trust input for verification; callers remain
    /// responsible for deciding whether the fingerprint is trusted.
    pub fn expected_signer_from_key(key: &MajikKey) -> R<ExpectedSignerV2> {
        Self::V2.expected_signer_from_key(key)
    }

    /// Normalize a typed V1 record into the current V2 model without re-signing.
    pub fn migrate_v1_to_v2(signature: &MajikSignatureV1Record) -> R<MajikSignatureRecordV2> {
        let json = signature.to_json();
        MajikSignatureRecordV2::from_legacy_json(&json)
    }

    /// Normalize a V1 JSON record into the current V2 model without re-signing.
    pub fn migrate_v1_to_v2_json(signature: &MajikSignatureJSON) -> R<MajikSignatureRecordV2> {
        MajikSignatureRecordV2::from_legacy_json(signature)
    }

    /// Rehydrate a version-tagged compact record using independently trusted keys.
    pub fn from_compact(
        compact: MajikCompactSignatureInput,
        trusted_signer: ExpectedCompactSignerInput,
    ) -> R<MajikSignatureRecordInput> {
        match (compact, trusted_signer) {
            (MajikCompactSignatureInput::V1(compact), ExpectedCompactSignerInput::V1(keys)) => {
                MajikSignatureV1Record::from_compact(&compact, &keys.ed_public_key, &keys.ml_dsa_public_key)
                    .map(MajikSignatureRecordInput::V1)
            }
            (MajikCompactSignatureInput::V2(compact), ExpectedCompactSignerInput::V2(keys)) => {
                MajikSignatureRecordV2::from_compact(compact, &keys).map(MajikSignatureRecordInput::V2)
            }
            (MajikCompactSignatureInput::V1(_), ExpectedCompactSignerInput::V2(_)) => {
                Err(MajikSignatureError::validation(
                    "V1 compact signatures require V1 trusted public keys",
                    Some("expectedSigner"),
                ))
            }
            (MajikCompactSignatureInput::V2(_), ExpectedCompactSignerInput::V1(_)) => {
                Err(MajikSignatureError::validation(
                    "V2 compact signatures require an algorithm-tagged V2 trusted signer",
                    Some("expectedSigner"),
                ))
            }
        }
    }

    /// Verify a compact record without trusting any public key carried in the record.
    pub fn verify_compact(
        content: &[u8],
        compact: MajikCompactSignatureInput,
        trusted_signer: ExpectedCompactSignerInput,
        now: Option<Timestamp>,
    ) -> R<VerificationOutput> {
        match (compact, trusted_signer) {
            (MajikCompactSignatureInput::V1(compact), ExpectedCompactSignerInput::V1(keys)) => {
                MajikSignatureV1Record::verify_compact(content, &compact, &keys).map(VerificationOutput::V1)
            }
            (MajikCompactSignatureInput::V2(compact), ExpectedCompactSignerInput::V2(keys)) => {
                let record = MajikSignatureRecordV2::from_compact(compact, &keys)?;
                record.verify(content, &keys, now).map(VerificationOutput::V2)
            }
            (MajikCompactSignatureInput::V1(_), ExpectedCompactSignerInput::V2(_)) => {
                Err(MajikSignatureError::validation(
                    "V1 compact verification requires V1 trusted public keys",
                    Some("expectedSigner"),
                ))
            }
            (MajikCompactSignatureInput::V2(_), ExpectedCompactSignerInput::V1(_)) => {
                Err(MajikSignatureError::validation(
                    "V2 compact verification requires an algorithm-tagged V2 trusted signer",
                    Some("expectedSigner"),
                ))
            }
        }
    }

    /// Derive a V2 trusted signer using an explicitly selected algorithm subset.
    pub fn expected_signer_from_key_with_algorithms(
        key: &MajikKey,
        algorithms: &[String],
    ) -> R<ExpectedSignerV2> {
        ExpectedSignerV2::from_majik_key(key, algorithms)
    }

    /// Sign a supported file and embed a new V2 signature envelope.
    pub fn sign_file(
        file: &[u8],
        key: &MajikKey,
        options: Option<&SignFileV2Options>,
    ) -> R<SignFileV2Result> {
        MajikSignatureEmbedV2::sign_file(file, key, options)
    }

    /// Sign a supported file and return detached V2 evidence without mutating the file.
    pub fn sign_file_detached(
        file: &[u8],
        key: &MajikKey,
        options: Option<&SignFileV2Options>,
    ) -> R<SignFileDetachedV2Result> {
        MajikSignatureEmbedV2::sign_file_detached(file, key, options)
    }

    /// Extract and verify an embedded V2 envelope against the supplied trust options.
    pub fn verify_file(file: &[u8], options: Option<&VerifyFileV2Options>) -> R<FileVerificationV2> {
        MajikSignatureEmbedV2::verify_file(file, options)
    }

    /// Verify file bytes against a separately supplied V2 envelope.
    pub fn verify_file_detached(
        file: &[u8],
        envelope: &EnvelopeInputV2,
        options: Option<&VerifyFileV2Options>,
    ) -> R<FileVerificationV2> {
        MajikSignatureEmbedV2::verify_file_detached(file, envelope, options)
    }

    /// Verify an embedded V2 file with an independent MajikKey trust source.
    pub fn verify_file_with_key(
        file: &[u8],
        key: &MajikKey,
        options: Option<&VerifyFileV2Options>,
    ) -> R<FileVerificationV2> {
        MajikSignatureEmbedV2::verify_file_with_key(file, key, options)
    }

    /// Verify a detached V2 envelope with an independent MajikKey trust source.
    pub fn verify_file_detached_with_key(
        file: &[u8],
        envelope: &EnvelopeInputV2,
        key: &MajikKey,
        options: Option<&VerifyFileV2Options>,
    ) -> R<FileVerificationV2> {
        MajikSignatureEmbedV2::verify_file_detached_with_key(file, envelope, key, options)
    }

    /// Verify chronological signer order for an embedded V2 file.
    pub fn verify_file_order(
        file: &[u8],
        expected_order: &[ExpectedSignerV2],
        options: Option<&crate::protocol::v2::embed::VerifyFileOrderV2Options>,
    ) -> R<crate::protocol::v2::types::SignatureOrderResultV2> {
        MajikSignatureEmbedV2::verify_file_order(file, expected_order, options)
    }

    /// Compatibility alias for detached chronological signing-order verification.
    pub fn verify_file_detached_order(
        file: &[u8],
        envelope: &EnvelopeInputV2,
        expected_order: &[ExpectedSignerV2],
        options: Option<&crate::protocol::v2::embed::VerifyFileOrderV2Options>,
    ) -> R<crate::protocol::v2::types::SignatureOrderResultV2> {
        MajikSignatureEmbedV2::verify_file_detached_order(file, envelope, expected_order, options)
    }

    /// Verify chronological signer order for detached V2 evidence.
    pub fn verify_detached_order(
        file: &[u8],
        envelope: &EnvelopeInputV2,
        expected_order: &[ExpectedSignerV2],
        options: Option<&crate::protocol::v2::embed::VerifyFileOrderV2Options>,
    ) -> R<crate::protocol::v2::types::SignatureOrderResultV2> {
        MajikSignatureEmbedV2::verify_detached_order(file, envelope, expected_order, options)
    }

    /// Verify the latest embedded revision and historical signer commitments.
    pub fn verify_file_chain(
        file: &[u8],
        options: Option<&VerifyFileV2Options>,
    ) -> R<crate::protocol::v2::types::FileChainVerificationV2> {
        MajikSignatureEmbedV2::verify_file_chain(file, options)
    }

    /// Verify the latest detached revision and historical signer commitments.
    pub fn verify_detached_chain(
        file: &[u8],
        envelope: &EnvelopeInputV2,
        options: Option<&VerifyFileV2Options>,
    ) -> R<crate::protocol::v2::types::FileChainVerificationV2> {
        MajikSignatureEmbedV2::verify_detached_chain(file, envelope, options)
    }

    /// Compatibility alias for detached latest-revision chain verification.
    pub fn verify_file_detached_chain(
        file: &[u8],
        envelope: &EnvelopeInputV2,
        options: Option<&VerifyFileV2Options>,
    ) -> R<crate::protocol::v2::types::FileChainVerificationV2> {
        MajikSignatureEmbedV2::verify_file_detached_chain(file, envelope, options)
    }

    /// Verify a supplied archive of prior revisions against an embedded V2 chain.
    pub fn verify_file_revisions(
        final_file: &[u8],
        revisions: &[&[u8]],
        options: Option<&crate::protocol::v2::embed::VerifyFileRevisionsV2Options>,
    ) -> R<crate::protocol::v2::types::RevisionSetVerificationV2> {
        MajikSignatureEmbedV2::verify_file_revisions(final_file, revisions, options)
    }

    /// Verify a supplied archive of prior revisions against a detached V2 chain.
    pub fn verify_detached_revisions(
        final_file: &[u8],
        revisions: &[&[u8]],
        envelope: &EnvelopeInputV2,
        options: Option<&crate::protocol::v2::embed::VerifyFileRevisionsV2Options>,
    ) -> R<crate::protocol::v2::types::RevisionSetVerificationV2> {
        MajikSignatureEmbedV2::verify_detached_revisions(final_file, revisions, envelope, options)
    }

    /// Sign an in-memory batch into a V2 MJKSMAP or separate MJKSIG sidecars.
    pub fn sign_batch_detached(
        files: &[BatchFileInputV2],
        key: &MajikKey,
        options: Option<&BatchSignOptionsV2>,
    ) -> R<BatchSignResultV2> {
        MajikSignatureBatchV2::sign_batch_detached(files, key, options)
    }

    /// Sign canonical unsigned reader inputs into a V2 detached batch.
    pub fn sign_batch_detached_stream(
        files: &mut [StreamingBatchFileInputV2<'_>],
        key: &MajikKey,
        options: Option<&BatchSignOptionsV2>,
        streaming: &mut BatchStreamingOptionsV2<'_>,
    ) -> R<BatchSignResultV2> {
        MajikSignatureBatchV2::sign_batch_detached_stream(files, key, options, streaming)
    }

    /// Verify buffered files against a V2 MJKSMAP.
    pub fn verify_files_from_mjksmap(
        map: &crate::protocol::v2::mjksmap::MajikSignatureMapV2,
        files: &[BatchVerifyInputV2],
        options: Option<&BatchVerifyOptionsV2>,
    ) -> R<Vec<FileVerifyResultV2>> {
        MajikSignatureBatchV2::verify_files_from_mjksmap(map, files, options)
    }

    /// Verify canonical unsigned reader inputs against a V2 MJKSMAP in one pass per file.
    pub fn verify_files_from_mjksmap_stream(
        map: &crate::protocol::v2::mjksmap::MajikSignatureMapV2,
        files: &mut [StreamingBatchVerifyInputV2<'_>],
        options: Option<&BatchStreamingVerifyOptionsV2>,
        streaming: &mut BatchStreamingOptionsV2<'_>,
    ) -> R<Vec<FileVerifyResultV2>> {
        MajikSignatureBatchV2::verify_files_from_mjksmap_stream(map, files, options, streaming)
    }

    /// Verify a V2 batch using a MajikKey as the independent trust source.
    pub fn verify_files_from_mjksmap_with_key(
        map: &crate::protocol::v2::mjksmap::MajikSignatureMapV2,
        files: &[BatchVerifyInputV2],
        key: &MajikKey,
        options: Option<&BatchVerifyOptionsV2>,
        algorithms: Option<&[String]>,
    ) -> R<Vec<FileVerifyResultV2>> {
        MajikSignatureBatchV2::verify_files_from_mjksmap_with_key(map, files, key, options, algorithms)
    }

    /// Summarize per-file V2 batch verification results.
    pub fn summarize_batch_verification(results: &[FileVerifyResultV2]) -> BatchVerifySummaryV2 {
        MajikSignatureBatchV2::summarize_batch_verification(results)
    }

    /// Extract a V2 envelope without asserting signer trust.
    pub fn extract_envelope(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Option<(MultiSigEnvelopeV2JSON, String, String)>> {
        MajikSignatureEmbedV2::extract_envelope(file, mime_type, force_fallback)
    }

    /// Add or update an envelope integrity seal without re-signing signer records.
    pub fn seal_file(
        file: &[u8],
        sealed_by: &str,
        timestamp: Option<&str>,
        mime_type: Option<&str>,
        force_fallback: bool,
        hash_algorithm: Option<HashAlgorithmId>,
    ) -> R<(Vec<u8>, MultiSigEnvelopeV2JSON, String, String)> {
        MajikSignatureEmbedV2::seal_file(
            file,
            sealed_by,
            timestamp,
            mime_type,
            force_fallback,
            hash_algorithm,
        )
    }

    /// Read an embedded V2 envelope's signer allowlist.
    pub fn get_allowlist(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Option<Vec<ExpectedSignerV2>>> {
        MajikSignatureEmbedV2::get_allowlist(file, mime_type, force_fallback)
    }

    /// Read all/signed/pending signer state from an embedded V2 envelope.
    pub fn get_signatories(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
        filter: Option<crate::protocol::v2::types::SignatoriesFilterV2>,
    ) -> R<Option<crate::protocol::v2::types::SignatoriesResultV2>> {
        MajikSignatureEmbedV2::get_signatories(file, mime_type, force_fallback, filter)
    }

    pub fn get_signed_signatories(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Option<crate::protocol::v2::types::SignatoriesResultV2>> {
        MajikSignatureEmbedV2::get_signed_signatories(file, mime_type, force_fallback)
    }

    pub fn get_pending_signatories(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Option<crate::protocol::v2::types::SignatoriesResultV2>> {
        MajikSignatureEmbedV2::get_pending_signatories(file, mime_type, force_fallback)
    }

    pub fn get_all_signatories(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Option<crate::protocol::v2::types::SignatoriesResultV2>> {
        MajikSignatureEmbedV2::get_all_signatories(file, mime_type, force_fallback)
    }

    pub fn get_issuer(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Option<crate::protocol::v2::types::SignatoryInfoV2>> {
        MajikSignatureEmbedV2::get_issuer(file, mime_type, force_fallback)
    }

    pub fn get_envelope_info(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Option<crate::protocol::v2::types::EnvelopeInfoV2>> {
        MajikSignatureEmbedV2::get_envelope_info(file, mime_type, force_fallback)
    }

    pub fn is_multi_sig(file: &[u8], mime_type: Option<&str>, force_fallback: bool) -> R<bool> {
        MajikSignatureEmbedV2::is_multi_sig(file, mime_type, force_fallback)
    }

    pub fn can_sign(
        file: &[u8],
        signer: &ExpectedSignerV2,
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<crate::protocol::v2::types::CanSignResultV2> {
        MajikSignatureEmbedV2::can_sign(file, signer, mime_type, force_fallback)
    }

    pub fn has_signature(file: &[u8], mime_type: Option<&str>, force_fallback: bool) -> R<bool> {
        MajikSignatureEmbedV2::has_signature(file, mime_type, force_fallback)
    }

    pub fn is_signed(file: &[u8], mime_type: Option<&str>, force_fallback: bool) -> R<bool> {
        MajikSignatureEmbedV2::is_signed(file, mime_type, force_fallback)
    }

    pub fn verify_seal(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<crate::protocol::v2::types::IntegrityResultV2> {
        MajikSignatureEmbedV2::verify_seal(file, mime_type, force_fallback)
    }

    pub fn get_seal_info(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Option<crate::protocol::v2::types::SealInfoV2>> {
        MajikSignatureEmbedV2::get_seal_info(file, mime_type, force_fallback)
    }

    pub fn is_sealed(file: &[u8], mime_type: Option<&str>, force_fallback: bool) -> R<bool> {
        MajikSignatureEmbedV2::is_sealed(file, mime_type, force_fallback)
    }

    pub fn can_anchor(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<crate::protocol::v2::types::CanSignResultV2> {
        MajikSignatureEmbedV2::can_anchor(file, mime_type, force_fallback)
    }

    pub fn register_chain_anchor(
        file: &[u8],
        anchor: crate::protocol::v2::types::ChainAnchorV2,
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<(Vec<u8>, String, String)> {
        MajikSignatureEmbedV2::register_chain_anchor(file, anchor, mime_type, force_fallback)
    }

    pub fn get_chain_anchors(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Vec<crate::protocol::v2::types::ChainAnchorV2>> {
        MajikSignatureEmbedV2::get_chain_anchors(file, mime_type, force_fallback)
    }

    pub fn extract_from(
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> R<Vec<MajikSignatureRecordV2>> {
        MajikSignatureEmbedV2::extract_from(file, mime_type, force_fallback)
    }

    pub fn strip_from(file: &[u8], mime_type: Option<&str>, force_fallback: bool) -> R<Vec<u8>> {
        MajikSignatureEmbedV2::strip_from(file, mime_type, force_fallback)
    }

    pub fn build_chain_anchor_memo(seal_hash: &crate::core::hash::MajikHashJSON) -> R<String> {
        MajikSignatureEmbedV2::build_chain_anchor_memo(seal_hash)
    }

    pub fn list_handlers() -> Vec<String> {
        MajikSignatureEmbedV2::list_handlers()
    }

    /// Create a detached V2 file signature bound to an authoritative SignRoom context.
    pub fn sign_session_file(
        file: &[u8],
        key: &MajikKey,
        options: &SessionFileSignOptionsV2,
    ) -> R<SessionFileSignResultV2> {
        crate::protocol::v2::session::MajikSignatureSessionV2::sign_file(file, key, options)
    }

    /// Verify detached V2 SignRoom evidence against supplied contexts and trusted keys.
    pub fn verify_session_file(
        file: &[u8],
        envelope: &EnvelopeInputV2,
        options: &SessionFileVerifyOptionsV2,
    ) -> R<SessionFileVerificationResultV2> {
        crate::protocol::v2::session::MajikSignatureSessionV2::verify_file(file, envelope, options)
    }

    /// Issue a V2 timestamp token for a prepared content/signature digest request.
    pub fn sign_tsa(
        request: &MajikTsaRequestV2,
        key: &MajikKey,
        tsa: TsaIdentityV2,
        options: Option<&SignTsaOptionsV2>,
    ) -> R<MajikTimestampV2> {
        MajikSignatureRecordV2::sign_tsa(request, key, tsa, options)
    }

    /// Verify an attached V2 TSA token; signer trust is optional but explicit.
    pub fn verify_tsa(
        signature: &MajikSignatureRecordV2,
        trusted_tsa_signer: Option<&ExpectedSignerV2>,
    ) -> R<TsaVerificationResultV2> {
        signature.verify_tsa(trusted_tsa_signer)
    }

    /// Parse a versioned signature JSON string without guessing its protocol.
    pub fn from_json_str(input: &str) -> R<MajikSignatureRecordInput> {
        if input.len() > MAX_SIGNATURE_RECORD_JSON_BYTES {
            return Err(MajikSignatureError::validation(
                format!(
                    "Signature JSON exceeds the maximum supported size of {MAX_SIGNATURE_RECORD_JSON_BYTES} bytes"
                ),
                Some("input"),
            ));
        }
        let value: Value = serde_json::from_str(input).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Signature payload is not valid JSON", error)
        })?;
        Self::from_json_value(&value)
    }
}
