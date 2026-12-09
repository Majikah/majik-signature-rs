//! Stable V2-first public signature facade, matching `majik-signature.ts`.
//!
//! New unsigned signing operations default to V2. Parsing and verification
//! dispatch only from the explicitly declared record version; an invalid V2
//! record is never retried as V1. The older V1 record type remains available
//! through `protocol::v1` and the historical crate-root exports.

use jiff::Timestamp;
use majik_key::MajikKey;
use serde_json::Value;
use std::io::Read;

use crate::core::hash::streaming::StreamingHashOptions;

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::protocol::v1::handler::MajikSignatureV1;
use crate::protocol::v1::signature::MajikSignature as MajikSignatureV1Record;
use crate::protocol::v1::types::{
    MajikSignatureJSON, MajikSignerPublicKeys, SignOptions as SignOptionsV1,
    VerificationResult as VerificationResultV1,
};
use crate::protocol::v2::handler::MajikSignatureV2;
use crate::protocol::v2::signature::MajikSignatureRecordV2;
use crate::protocol::v2::types::{
    ExpectedSignerV2, MajikSignatureV2JSON, SignOptionsV2, VerificationResultV2,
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

/// Version-specific verification result returned by the facade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationOutput {
    /// Result from the legacy V1 verifier.
    V1(VerificationResultV1),
    /// Result from the current V2 verifier.
    V2(VerificationResultV2),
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
    pub fn sign_stream<Rd: Read + ?Sized>(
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
    pub fn verify_stream<Rd: Read + ?Sized>(
        reader: &mut Rd,
        signature: &MajikSignatureRecordInput,
        expected_signer: &ExpectedSignerInput,
        now: Option<Timestamp>,
        streaming: &mut StreamingHashOptions<'_>,
    ) -> R<VerificationOutput> {
        match (signature, expected_signer) {
            (MajikSignatureRecordInput::V1(record), ExpectedSignerInput::V1(keys)) => {
                MajikSignatureV1Record::verify_reader_with_options(
                    reader,
                    record,
                    keys,
                    now,
                    streaming,
                )
                .map(VerificationOutput::V1)
            }
            (MajikSignatureRecordInput::V2(record), ExpectedSignerInput::V2(keys)) => {
                record
                    .verify_reader_with_options(reader, keys, now, streaming)
                    .map(VerificationOutput::V2)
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

    /// Parse a typed V1 JSON model explicitly.
    pub fn from_v1_json(json: &MajikSignatureJSON) -> R<MajikSignatureV1Record> {
        MajikSignatureV1Record::from_json(json)
    }

    /// Parse a typed V2 JSON model explicitly.
    pub fn from_v2_json(json: MajikSignatureV2JSON) -> R<MajikSignatureRecordV2> {
        MajikSignatureRecordV2::from_json(json)
    }

    /// Derive the default V2 trusted-signer key set from a Majik Key.
    ///
    /// The returned key set is a trust input for verification; callers remain
    /// responsible for deciding whether the fingerprint is trusted.
    pub fn expected_signer_from_key(key: &MajikKey) -> R<ExpectedSignerV2> {
        Self::V2.expected_signer_from_key(key)
    }

    /// Parse a versioned signature JSON string without guessing its protocol.
    pub fn from_json_str(input: &str) -> R<MajikSignatureRecordInput> {
        let value: Value = serde_json::from_str(input).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Signature payload is not valid JSON", error)
        })?;
        Self::from_json_value(&value)
    }
}
