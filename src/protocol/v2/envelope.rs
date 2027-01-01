//! V2 multi-signature envelope runtime.
//!
//! The envelope validates canonical signature unions, issuer policy commitments,
//! revision links, seals, and external chain-anchor metadata. CBOR/MJKSIG
//! conversion and complete V1-envelope migration remain separate compatibility work.

use std::collections::{HashMap, HashSet};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ciborium::value::Value;
use jiff::Timestamp;
use serde::Serialize;

use crate::core::cbor::{decode_cbor, encode_cbor};
use crate::core::constants::{
    MAJIK_SEAL_DOMAIN, MAX_ALLOWLIST_ENTRIES, MAX_ENVELOPE_BYTES, MAX_FILE_VERSIONS,
    MAX_FILE_VERSION_MESSAGE_CHARS, MAX_SIGNATURES_PER_ENVELOPE, MAX_SIGNER_ID_CHARS, MAX_TIMESTAMP_CHARS,
    MJKSIG_HEADER_LEN, MJKSIG_MAGIC, MJKSIG_MAGIC_LEN, MJKSIG_SUPPORTED_VERSIONS, MJKSIG_VERSION,
};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{HashAlgorithmId, MajikHash, MajikHashJSON};
use crate::core::signature::{SignatureHandlerRegistry, SignatureValidator};
use crate::protocol::v1::envelope::MajikSignatureEnvelope;
use crate::protocol::v2::signature::{signature_cbor_value_to_json, MajikSignatureRecordV2};
use crate::protocol::v2::types::{
    AllowlistCheckResultV2, CanSignResultV2, ChainAnchorV2, EnvelopeAlgorithmRuleV2, EnvelopeInfoV2,
    EnvelopePolicyDataV2, EnvelopePolicyOptionsV2, EnvelopeSealV2, EnvelopeSignerRuleV2, ExpectedSignerV2,
    FileVersionV2, FileVersionV2Input, IntegrityResultV2, MajikSignatureV2JSON, MultiSigEnvelopeV2JSON,
    PolicyIntegrityV2, SealInfoV2, SignatoriesFilterV2, SignatoriesResultV2, SignatoryInfoV2, SignerKeyEntry,
    VerificationResultV2,
};

type R<T> = MajikSignatureResult<T>;

fn cbor_map(fields: Vec<(&str, Value)>) -> Value {
    Value::Map(fields.into_iter().map(|(key, value)| (Value::Text(key.to_string()), value)).collect())
}

fn cbor_text(value: &str) -> Value {
    Value::Text(value.to_string())
}

fn cbor_uint(value: u64) -> Value {
    Value::Integer(value.into())
}

fn cbor_bytes_from_base64(value: &str, field: &str) -> R<Value> {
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

fn cbor_hash_to_value(value: &MajikHashJSON) -> R<Value> {
    let hash = MajikHash::from_json(value)?;
    Ok(cbor_map(vec![("alg", cbor_text(hash.alg().as_str())), ("hash", Value::Bytes(hash.to_bytes()))]))
}

fn cbor_get<'a>(value: &'a Value, key: &str, field: &str) -> R<Option<&'a Value>> {
    let Value::Map(entries) = value else {
        return Err(MajikSignatureError::serialization(format!("{field} must be a CBOR map")));
    };
    Ok(entries.iter().find_map(|(candidate, value)| match candidate {
        Value::Text(name) if name == key => Some(value),
        _ => None,
    }))
}

fn cbor_required<'a>(value: &'a Value, key: &str, field: &str) -> R<&'a Value> {
    cbor_get(value, key, field)?
        .ok_or_else(|| MajikSignatureError::serialization(format!("{field}.{key} is required")))
}

fn cbor_required_text(value: &Value, field: &str) -> R<String> {
    match value {
        Value::Text(text) => Ok(text.clone()),
        _ => Err(MajikSignatureError::serialization(format!("{field} must be CBOR text"))),
    }
}

fn cbor_required_u64(value: &Value, field: &str) -> R<u64> {
    match value {
        Value::Integer(integer) => u64::try_from(i128::from(*integer))
            .map_err(|_| MajikSignatureError::serialization(format!("{field} must be an unsigned integer"))),
        _ => Err(MajikSignatureError::serialization(format!("{field} must be an unsigned integer"))),
    }
}

fn cbor_bytes_to_base64(value: &Value, field: &str) -> R<String> {
    let bytes = match value {
        Value::Bytes(bytes) => bytes,
        Value::Tag(64, inner) => match inner.as_ref() {
            Value::Bytes(bytes) => bytes,
            _ => {
                return Err(MajikSignatureError::serialization(format!("{field} must be a CBOR byte string")))
            }
        },
        _ => return Err(MajikSignatureError::serialization(format!("{field} must be a CBOR byte string"))),
    };
    Ok(B64.encode(bytes))
}

fn cbor_hash_from_value(value: &Value, field: &str) -> R<MajikHashJSON> {
    let algorithm = cbor_required_text(cbor_required(value, "alg", field)?, &format!("{field}.alg"))?;
    let encoded = cbor_bytes_to_base64(cbor_required(value, "hash", field)?, &format!("{field}.hash"))?;
    Ok(MajikHash::from_base64(&encoded, HashAlgorithmId::parse(&algorithm)?)?.to_json())
}

fn cbor_check_keys(value: &Value, allowed: &[&str], field: &str) -> R<()> {
    let Value::Map(entries) = value else {
        return Err(MajikSignatureError::serialization(format!("{field} must be a CBOR map")));
    };
    for (key, _) in entries {
        let Value::Text(key) = key else {
            return Err(MajikSignatureError::serialization(format!("{field} keys must be text")));
        };
        if !allowed.contains(&key.as_str()) {
            return Err(MajikSignatureError::serialization(format!(
                "{field} contains undeclared field {key}"
            )));
        }
    }
    Ok(())
}

fn cbor_policy_to_value(policy: &EnvelopePolicyDataV2) -> R<Value> {
    let signers = match &policy.signers {
        EnvelopeSignerRuleV2::Open => cbor_map(vec![("mode", cbor_text("open"))]),
        EnvelopeSignerRuleV2::Allowlist { allowed_signers } => {
            let entries = allowed_signers
                .iter()
                .map(|signer| {
                    let keys = signer
                        .keys
                        .iter()
                        .map(|key| {
                            Ok(cbor_map(vec![
                                ("id", cbor_text(&key.id)),
                                (
                                    "publicKey",
                                    cbor_bytes_from_base64(
                                        &key.public_key,
                                        "policy.allowedSigners.publicKey",
                                    )?,
                                ),
                            ]))
                        })
                        .collect::<R<Vec<_>>>()?;
                    Ok(cbor_map(vec![
                        (
                            "signerId",
                            cbor_bytes_from_base64(&signer.signer_id, "policy.allowedSigners.signerId")?,
                        ),
                        ("keys", Value::Array(keys)),
                    ]))
                })
                .collect::<R<Vec<_>>>()?;
            cbor_map(vec![("mode", cbor_text("allowlist")), ("allowedSigners", Value::Array(entries))])
        }
    };
    let algorithms = match &policy.algorithms {
        EnvelopeAlgorithmRuleV2::Issuer => cbor_map(vec![("mode", cbor_text("issuer"))]),
        EnvelopeAlgorithmRuleV2::Open => cbor_map(vec![("mode", cbor_text("open"))]),
        EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms } => cbor_map(vec![
            ("mode", cbor_text("allowlist")),
            ("allowedAlgorithms", Value::Array(allowed_algorithms.iter().map(|id| cbor_text(id)).collect())),
        ]),
    };
    Ok(cbor_map(vec![
        ("version", cbor_uint(policy.version as u64)),
        ("issuerSignerId", cbor_bytes_from_base64(&policy.issuer_signer_id, "policy.issuerSignerId")?),
        ("signers", signers),
        ("algorithms", algorithms),
    ]))
}

fn cbor_policy_from_value(value: &Value) -> R<EnvelopePolicyDataV2> {
    cbor_check_keys(value, &["version", "issuerSignerId", "signers", "algorithms"], "policy")?;
    let version =
        u8::try_from(cbor_required_u64(cbor_required(value, "version", "policy")?, "policy.version")?)
            .map_err(|_| MajikSignatureError::serialization("policy.version exceeds u8"))?;
    let issuer_signer_id =
        cbor_bytes_to_base64(cbor_required(value, "issuerSignerId", "policy")?, "policy.issuerSignerId")?;

    let signer_rule = cbor_required(value, "signers", "policy")?;
    cbor_check_keys(signer_rule, &["mode", "allowedSigners"], "policy.signers")?;
    let signer_mode =
        cbor_required_text(cbor_required(signer_rule, "mode", "policy.signers")?, "policy.signers.mode")?;
    let signers = match signer_mode.as_str() {
        "open" => EnvelopeSignerRuleV2::Open,
        "allowlist" => {
            let values = match cbor_required(signer_rule, "allowedSigners", "policy.signers")? {
                Value::Array(values) => values,
                _ => {
                    return Err(MajikSignatureError::serialization(
                        "policy.signers.allowedSigners must be an array",
                    ))
                }
            };
            let allowed_signers = values
                .iter()
                .map(|signer| {
                    cbor_check_keys(signer, &["signerId", "keys"], "policy.allowedSigners")?;
                    let signer_id = cbor_bytes_to_base64(
                        cbor_required(signer, "signerId", "policy.allowedSigners")?,
                        "policy.allowedSigners.signerId",
                    )?;
                    let key_values = match cbor_required(signer, "keys", "policy.allowedSigners")? {
                        Value::Array(values) => values,
                        _ => {
                            return Err(MajikSignatureError::serialization(
                                "policy.allowedSigners.keys must be an array",
                            ))
                        }
                    };
                    let keys = key_values
                        .iter()
                        .map(|key| {
                            cbor_check_keys(key, &["id", "publicKey"], "policy.allowedSigners.keys")?;
                            Ok(SignerKeyEntry {
                                id: cbor_required_text(
                                    cbor_required(key, "id", "policy.allowedSigners.keys")?,
                                    "policy.allowedSigners.keys.id",
                                )?,
                                public_key: cbor_bytes_to_base64(
                                    cbor_required(key, "publicKey", "policy.allowedSigners.keys")?,
                                    "policy.allowedSigners.keys.publicKey",
                                )?,
                            })
                        })
                        .collect::<R<Vec<_>>>()?;
                    Ok(ExpectedSignerV2 { signer_id, keys })
                })
                .collect::<R<Vec<_>>>()?;
            EnvelopeSignerRuleV2::Allowlist { allowed_signers }
        }
        _ => return Err(MajikSignatureError::serialization("Unsupported policy.signers.mode")),
    };

    let algorithm_rule = cbor_required(value, "algorithms", "policy")?;
    cbor_check_keys(algorithm_rule, &["mode", "allowedAlgorithms"], "policy.algorithms")?;
    let algorithm_mode = cbor_required_text(
        cbor_required(algorithm_rule, "mode", "policy.algorithms")?,
        "policy.algorithms.mode",
    )?;
    let algorithms = match algorithm_mode.as_str() {
        "issuer" => EnvelopeAlgorithmRuleV2::Issuer,
        "open" => EnvelopeAlgorithmRuleV2::Open,
        "allowlist" => {
            let values = match cbor_required(algorithm_rule, "allowedAlgorithms", "policy.algorithms")? {
                Value::Array(values) => values,
                _ => {
                    return Err(MajikSignatureError::serialization(
                        "policy.algorithms.allowedAlgorithms must be an array",
                    ))
                }
            };
            let ids = values
                .iter()
                .map(|value| cbor_required_text(value, "policy.algorithms.allowedAlgorithms[]"))
                .collect::<R<Vec<_>>>()?;
            EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms: ids }
        }
        _ => return Err(MajikSignatureError::serialization("Unsupported policy.algorithms.mode")),
    };

    Ok(EnvelopePolicyDataV2 { version, issuer_signer_id, signers, algorithms })
}

fn cbor_file_version_to_value(entry: &FileVersionV2) -> R<Value> {
    let mut fields = vec![
        ("hashVersion", cbor_uint(entry.hash_version as u64)),
        ("version", cbor_uint(entry.version)),
        ("timestamp", cbor_text(&entry.timestamp)),
        ("contentHash", cbor_hash_to_value(&entry.content_hash)?),
    ];
    if let Some(previous) = entry.previous_version_hash.as_ref() {
        fields.push(("previousVersionHash", cbor_hash_to_value(previous)?));
    }
    if let Some(created_by) = entry.created_by.as_deref() {
        fields.push(("createdBy", cbor_bytes_from_base64(created_by, "fileVersion.createdBy")?));
    }
    if let Some(message) = entry.message.as_deref() {
        fields.push(("message", cbor_text(message)));
    }
    Ok(cbor_map(fields))
}

fn cbor_file_version_from_value(value: &Value) -> R<FileVersionV2> {
    cbor_check_keys(
        value,
        &[
            "hashVersion",
            "version",
            "timestamp",
            "contentHash",
            "previousVersionHash",
            "createdBy",
            "message",
        ],
        "fileVersion",
    )?;
    let hash_version = u8::try_from(cbor_required_u64(
        cbor_required(value, "hashVersion", "fileVersion")?,
        "fileVersion.hashVersion",
    )?)
    .map_err(|_| MajikSignatureError::serialization("fileVersion.hashVersion exceeds u8"))?;
    let version = cbor_required_u64(cbor_required(value, "version", "fileVersion")?, "fileVersion.version")?;
    let timestamp =
        cbor_required_text(cbor_required(value, "timestamp", "fileVersion")?, "fileVersion.timestamp")?;
    let content_hash =
        cbor_hash_from_value(cbor_required(value, "contentHash", "fileVersion")?, "fileVersion.contentHash")?;
    let previous_version_hash = cbor_get(value, "previousVersionHash", "fileVersion")?
        .map(|value| cbor_hash_from_value(value, "fileVersion.previousVersionHash"))
        .transpose()?;
    let created_by = cbor_get(value, "createdBy", "fileVersion")?
        .map(|value| cbor_bytes_to_base64(value, "fileVersion.createdBy"))
        .transpose()?;
    let message = cbor_get(value, "message", "fileVersion")?
        .map(|value| cbor_required_text(value, "fileVersion.message"))
        .transpose()?;
    Ok(FileVersionV2 {
        hash_version,
        version,
        timestamp,
        content_hash,
        previous_version_hash,
        created_by,
        message,
    })
}

fn cbor_chain_anchor_to_value(anchor: &ChainAnchorV2) -> R<Value> {
    Ok(cbor_map(vec![
        ("version", cbor_uint(anchor.version as u64)),
        ("id", cbor_text(&anchor.id)),
        ("chain", cbor_text(&anchor.chain)),
        ("network", cbor_text(&anchor.network)),
        ("digest", cbor_hash_to_value(&anchor.digest)?),
        ("memo", cbor_text(&anchor.memo)),
        ("txSignature", cbor_text(&anchor.tx_signature)),
        ("slot", anchor.slot.map(cbor_uint).unwrap_or(Value::Null)),
        ("blockTime", anchor.block_time.map(cbor_uint).unwrap_or(Value::Null)),
        ("confirmedAt", anchor.confirmed_at.as_deref().map(cbor_text).unwrap_or(Value::Null)),
        (
            "status",
            cbor_text(match anchor.status {
                crate::anchor::types::MajikChainAnchorStatus::Pending => "pending",
                crate::anchor::types::MajikChainAnchorStatus::Confirmed => "confirmed",
                crate::anchor::types::MajikChainAnchorStatus::Finalized => "finalized",
                crate::anchor::types::MajikChainAnchorStatus::Failed => "failed",
            }),
        ),
    ]))
}

fn cbor_nullable_u64(value: Option<&Value>, field: &str) -> R<Option<u64>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(value) => cbor_required_u64(value, field).map(Some),
    }
}

fn cbor_nullable_text(value: Option<&Value>, field: &str) -> R<Option<String>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(value) => cbor_required_text(value, field).map(Some),
    }
}

fn cbor_chain_anchor_from_value(value: &Value) -> R<ChainAnchorV2> {
    cbor_check_keys(
        value,
        &[
            "version",
            "id",
            "chain",
            "network",
            "digest",
            "memo",
            "txSignature",
            "slot",
            "blockTime",
            "confirmedAt",
            "status",
        ],
        "chainAnchor",
    )?;
    let version = u8::try_from(cbor_required_u64(
        cbor_required(value, "version", "chainAnchor")?,
        "chainAnchor.version",
    )?)
    .map_err(|_| MajikSignatureError::serialization("chainAnchor.version exceeds u8"))?;
    let status =
        match cbor_required_text(cbor_required(value, "status", "chainAnchor")?, "chainAnchor.status")?
            .as_str()
        {
            "pending" => crate::anchor::types::MajikChainAnchorStatus::Pending,
            "confirmed" => crate::anchor::types::MajikChainAnchorStatus::Confirmed,
            "finalized" => crate::anchor::types::MajikChainAnchorStatus::Finalized,
            "failed" => crate::anchor::types::MajikChainAnchorStatus::Failed,
            _ => return Err(MajikSignatureError::serialization("Invalid chainAnchor.status")),
        };
    Ok(ChainAnchorV2 {
        version,
        id: cbor_required_text(cbor_required(value, "id", "chainAnchor")?, "chainAnchor.id")?,
        chain: cbor_required_text(cbor_required(value, "chain", "chainAnchor")?, "chainAnchor.chain")?,
        network: cbor_required_text(cbor_required(value, "network", "chainAnchor")?, "chainAnchor.network")?,
        digest: cbor_hash_from_value(cbor_required(value, "digest", "chainAnchor")?, "chainAnchor.digest")?,
        memo: cbor_required_text(cbor_required(value, "memo", "chainAnchor")?, "chainAnchor.memo")?,
        tx_signature: cbor_required_text(
            cbor_required(value, "txSignature", "chainAnchor")?,
            "chainAnchor.txSignature",
        )?,
        slot: cbor_nullable_u64(cbor_get(value, "slot", "chainAnchor")?, "chainAnchor.slot")?,
        block_time: cbor_nullable_u64(cbor_get(value, "blockTime", "chainAnchor")?, "chainAnchor.blockTime")?,
        confirmed_at: cbor_nullable_text(
            cbor_get(value, "confirmedAt", "chainAnchor")?,
            "chainAnchor.confirmedAt",
        )?,
        status,
    })
}

const MAX_CHAIN_ANCHOR_FIELD_CHARS: usize = 256;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalFileVersionV1 {
    version: u64,
    timestamp: String,
    content_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_version_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalFileVersionV2 {
    hash_version: u8,
    version: u64,
    timestamp: String,
    content_hash: MajikHashJSON,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_version_hash: Option<MajikHashJSON>,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum CanonicalFileVersion {
    V1(CanonicalFileVersionV1),
    V2(CanonicalFileVersionV2),
}

fn canonical_file_version(entry: &FileVersionV2) -> R<CanonicalFileVersion> {
    let content_hash = MajikHash::from_json(&entry.content_hash)?;
    let previous_hash = entry.previous_version_hash.as_ref().map(MajikHash::from_json).transpose()?;
    match entry.hash_version {
        1 => Ok(CanonicalFileVersion::V1(CanonicalFileVersionV1 {
            version: entry.version,
            timestamp: entry.timestamp.clone(),
            content_hash: content_hash.to_base64(),
            previous_version_hash: previous_hash.map(|hash| hash.to_base64()),
            created_by: entry.created_by.clone(),
            message: entry.message.clone(),
        })),
        2 => Ok(CanonicalFileVersion::V2(CanonicalFileVersionV2 {
            hash_version: 2,
            version: entry.version,
            timestamp: entry.timestamp.clone(),
            content_hash: content_hash.to_json(),
            previous_version_hash: previous_hash.map(|hash| hash.to_json()),
            created_by: entry.created_by.clone(),
            message: entry.message.clone(),
        })),
        _ => Err(MajikSignatureError::validation(
            "fileVersions.hashVersion must be 1 or 2",
            Some("fileVersions.hashVersion"),
        )),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalSignatoryV1 {
    signer_id: String,
    ed_public_key: String,
    ml_dsa_public_key: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalSealV1 {
    ts: String,
    signatories: Vec<CanonicalSignatoryV1>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalSealV2<'a> {
    version: u8,
    timestamp: &'a str,
    sealed_by: &'a str,
    alg: &'a [String],
    signatures: &'a [crate::protocol::v2::types::MajikSignatureV2JSON],
    #[serde(skip_serializing_if = "Option::is_none")]
    allowlist: Option<&'a [ExpectedSignerV2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowlist_signer_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy: Option<&'a EnvelopePolicyDataV2>,
    file_versions: &'a [FileVersionV2],
}

fn validate_canonical_timestamp(value: &str, field: &'static str) -> R<()> {
    let bytes = value.as_bytes();
    let canonical_shape = bytes.len() == 24
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[19] == b'.'
        && bytes[23] == b'Z'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, byte)| matches!(i, 4 | 7 | 10 | 13 | 16 | 19 | 23) || byte.is_ascii_digit());
    if !canonical_shape || value.len() > MAX_TIMESTAMP_CHARS || value.parse::<Timestamp>().is_err() {
        return Err(MajikSignatureError::validation(
            format!("{field} must be a canonical ISO 8601 timestamp"),
            Some(field),
        ));
    }
    Ok(())
}

fn validate_fingerprint(value: &str, field: &'static str) -> R<()> {
    if value.is_empty() || value.len() > MAX_SIGNER_ID_CHARS {
        return Err(MajikSignatureError::validation(
            format!("{field} must be a bounded 32-byte Base64 fingerprint"),
            Some(field),
        ));
    }
    let decoded = B64.decode(value).map_err(|_| {
        MajikSignatureError::validation(format!("{field} must use canonical Base64"), Some(field))
    })?;
    if decoded.len() != 32 || B64.encode(decoded) != value {
        return Err(MajikSignatureError::validation(
            format!("{field} must encode exactly 32 bytes using canonical Base64"),
            Some(field),
        ));
    }
    Ok(())
}

fn canonical_signer(signer: &ExpectedSignerV2) -> R<ExpectedSignerV2> {
    validate_fingerprint(&signer.signer_id, "policy.allowedSigners.signerId")?;
    if signer.keys.is_empty()
        || signer.keys.len() > crate::core::constants::MAX_SIGNATURE_ALGORITHMS_PER_RECORD
    {
        return Err(MajikSignatureError::validation(
            "Policy signer must contain a bounded non-empty key list",
            Some("policy.signers.allowedSigners"),
        ));
    }
    let mut keys = signer.keys.clone();
    keys.sort_by(|left, right| left.id.cmp(&right.id));
    let mut previous: Option<&str> = None;
    for key in &keys {
        if previous == Some(key.id.as_str()) {
            return Err(MajikSignatureError::validation(
                "Policy signer keys must not contain duplicate algorithm IDs",
                Some("policy.signers.allowedSigners.keys"),
            ));
        }
        previous = Some(&key.id);
        SignatureHandlerRegistry::require(&key.id)?;
        SignatureValidator::validate_public_key(
            &key.id,
            &key.public_key,
            "policy.allowedSigners.keys.publicKey",
        )?;
    }
    Ok(ExpectedSignerV2 { signer_id: signer.signer_id.clone(), keys })
}

fn canonical_policy(input: &EnvelopePolicyDataV2) -> R<EnvelopePolicyDataV2> {
    validate_fingerprint(&input.issuer_signer_id, "policy.issuerSignerId")?;
    let signers = match &input.signers {
        EnvelopeSignerRuleV2::Open => EnvelopeSignerRuleV2::Open,
        EnvelopeSignerRuleV2::Allowlist { allowed_signers } => {
            if allowed_signers.is_empty() || allowed_signers.len() > MAX_ALLOWLIST_ENTRIES {
                return Err(MajikSignatureError::validation(
                    "Signer allowlist must contain a bounded non-empty list",
                    Some("policy.signers.allowedSigners"),
                ));
            }
            let mut normalized = allowed_signers.iter().map(canonical_signer).collect::<R<Vec<_>>>()?;
            normalized.sort_by(|left, right| left.signer_id.cmp(&right.signer_id));
            if normalized.windows(2).any(|pair| pair[0].signer_id == pair[1].signer_id) {
                return Err(MajikSignatureError::validation(
                    "Policy allowedSigners must not contain duplicate signer IDs",
                    Some("policy.signers.allowedSigners"),
                ));
            }
            if !normalized.iter().any(|entry| entry.signer_id == input.issuer_signer_id) {
                return Err(MajikSignatureError::validation(
                    "Policy signer allowlist must include its issuer",
                    Some("policy.signers.allowedSigners"),
                ));
            }
            EnvelopeSignerRuleV2::Allowlist { allowed_signers: normalized }
        }
    };
    let algorithms = match &input.algorithms {
        EnvelopeAlgorithmRuleV2::Issuer => EnvelopeAlgorithmRuleV2::Issuer,
        EnvelopeAlgorithmRuleV2::Open => EnvelopeAlgorithmRuleV2::Open,
        EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms } => {
            if allowed_algorithms.is_empty()
                || allowed_algorithms.len() > crate::core::constants::MAX_SIGNATURE_ALGORITHMS_PER_RECORD
            {
                return Err(MajikSignatureError::validation(
                    "Algorithm allowlist must contain a bounded non-empty list",
                    Some("policy.algorithms.allowedAlgorithms"),
                ));
            }
            let resolved = SignatureHandlerRegistry::resolve(allowed_algorithms)?;
            EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms: resolved }
        }
    };
    if input.version == 0
        && (!matches!(signers, EnvelopeSignerRuleV2::Allowlist { .. })
            || !matches!(algorithms, EnvelopeAlgorithmRuleV2::Open))
    {
        return Err(MajikSignatureError::validation(
            "Legacy policy version 0 only represents signer allowlist mode with open algorithms",
            Some("policy"),
        ));
    }
    if input.version > 1 {
        return Err(MajikSignatureError::validation(
            "Unsupported envelope policy version",
            Some("policy.version"),
        ));
    }
    Ok(EnvelopePolicyDataV2 {
        version: input.version,
        issuer_signer_id: input.issuer_signer_id.clone(),
        signers,
        algorithms,
    })
}

fn validate_file_versions(entries: &[FileVersionV2]) -> R<()> {
    if entries.len() > MAX_FILE_VERSIONS {
        return Err(MajikSignatureError::validation(
            "fileVersions exceeds the configured maximum",
            Some("fileVersions"),
        ));
    }
    for (index, entry) in entries.iter().enumerate() {
        if entry.hash_version != 1 && entry.hash_version != 2 {
            return Err(MajikSignatureError::validation(
                format!("fileVersions[{index}].hashVersion must be 1 or 2"),
                Some("fileVersions.hashVersion"),
            ));
        }
        if entry.version != (index + 1) as u64 {
            return Err(MajikSignatureError::validation(
                format!("fileVersions[{index}].version is not sequential"),
                Some("fileVersions.version"),
            ));
        }
        validate_canonical_timestamp(&entry.timestamp, "fileVersions.timestamp")?;
        MajikHash::from_json(&entry.content_hash)?;
        if let Some(previous) = &entry.previous_version_hash {
            MajikHash::from_json(previous)?;
        }
        if index == 0 && entry.previous_version_hash.is_some() {
            return Err(MajikSignatureError::validation(
                "First file version must not have previousVersionHash",
                Some("fileVersions.previousVersionHash"),
            ));
        }
        if let Some(created_by) = &entry.created_by {
            validate_fingerprint(created_by, "fileVersions.createdBy")?;
        }
        if let Some(message) = &entry.message {
            if message.chars().count() > MAX_FILE_VERSION_MESSAGE_CHARS {
                return Err(MajikSignatureError::validation(
                    "fileVersions.message exceeds the configured maximum",
                    Some("fileVersions.message"),
                ));
            }
        }
    }
    for index in 1..entries.len() {
        let previous = &entries[index - 1];
        let current = &entries[index];
        let expected_algorithm = current
            .previous_version_hash
            .as_ref()
            .map(|hash| HashAlgorithmId::parse(&hash.alg))
            .transpose()?
            .unwrap_or(MajikHash::from_json(&current.content_hash)?.alg());
        let expected = compute_file_version_entry_hash(previous, expected_algorithm)?;
        let supplied = current.previous_version_hash.as_ref().ok_or_else(|| {
            MajikSignatureError::validation(
                format!("fileVersions[{index}].previousVersionHash is missing"),
                Some("fileVersions.previousVersionHash"),
            )
        })?;
        if !expected.equals(&MajikHash::from_json(supplied)?) {
            return Err(MajikSignatureError::validation(
                format!("fileVersions[{index}].previousVersionHash does not link to the previous revision"),
                Some("fileVersions.previousVersionHash"),
            ));
        }
    }
    Ok(())
}

fn compute_file_version_entry_hash(entry: &FileVersionV2, algorithm: HashAlgorithmId) -> R<MajikHash> {
    let canonical = canonical_file_version(entry)?;
    let bytes = serde_json::to_vec(&canonical).map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to serialize file-version commitment", error)
    })?;
    let selected = if entry.hash_version == 1 { HashAlgorithmId::Sha256 } else { algorithm };
    Ok(MajikHash::digest(&bytes, selected))
}

fn compute_file_version_chain_hash(
    entries: &[FileVersionV2],
    algorithm: Option<HashAlgorithmId>,
) -> R<MajikHash> {
    let canonical = entries.iter().map(canonical_file_version).collect::<R<Vec<_>>>()?;
    let bytes = serde_json::to_vec(&canonical).map_err(|error| {
        MajikSignatureError::serialization_with_cause(
            "Unable to serialize file-version chain commitment",
            error,
        )
    })?;
    let default = entries
        .last()
        .map(|entry| MajikHash::from_json(&entry.content_hash).map(|hash| hash.alg()))
        .transpose()?
        .unwrap_or(HashAlgorithmId::Sha256);
    Ok(MajikHash::digest(&bytes, algorithm.unwrap_or(default)))
}

fn compute_allowlist_hash(allowlist: &[ExpectedSignerV2], algorithm: HashAlgorithmId) -> R<MajikHash> {
    let mut normalized = allowlist.iter().map(canonical_signer).collect::<R<Vec<_>>>()?;
    normalized.sort_by(|left, right| left.signer_id.cmp(&right.signer_id));
    let bytes = serde_json::to_vec(&normalized).map_err(|error| {
        MajikSignatureError::serialization_with_cause(
            "Unable to serialize policy allowlist commitment",
            error,
        )
    })?;
    Ok(MajikHash::digest(&bytes, algorithm))
}

fn compute_policy_hash(
    policy: &EnvelopePolicyDataV2,
    issuer_algorithms: &[String],
    algorithm: HashAlgorithmId,
) -> R<MajikHash> {
    if policy.version != 1 {
        return Err(MajikSignatureError::validation(
            "Only policy version 1 can be committed",
            Some("policy.version"),
        ));
    }
    let normalized = canonical_policy(policy)?;
    let mut algorithms = issuer_algorithms.to_vec();
    algorithms.sort();
    if algorithms.is_empty() || algorithms.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(MajikSignatureError::validation(
            "Issuer algorithm set must be non-empty and unique",
            Some("issuerAlgorithms"),
        ));
    }
    SignatureHandlerRegistry::resolve(&algorithms)?;
    if let EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms } = &normalized.algorithms {
        if algorithms.iter().any(|id| !allowed_algorithms.contains(id)) {
            return Err(MajikSignatureError::validation(
                "Issuer selected an algorithm outside policy.algorithms.allowedAlgorithms",
                Some("issuerAlgorithms"),
            ));
        }
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct PolicyCommitment<'a> {
        policy_domain: &'static str,
        policy: &'a EnvelopePolicyDataV2,
        issuer_algorithms: &'a [String],
    }
    let bytes = serde_json::to_vec(&PolicyCommitment {
        policy_domain: "majik-envelope-policy-v1",
        policy: &normalized,
        issuer_algorithms: &algorithms,
    })
    .map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to serialize policy commitment", error)
    })?;
    Ok(MajikHash::digest(&bytes, algorithm))
}

fn validate_anchor(anchor: &ChainAnchorV2, index: usize) -> R<()> {
    let fields = [
        ("id", anchor.id.as_str()),
        ("chain", anchor.chain.as_str()),
        ("network", anchor.network.as_str()),
        ("memo", anchor.memo.as_str()),
        ("txSignature", anchor.tx_signature.as_str()),
    ];
    for (name, value) in fields {
        if value.is_empty() || value.chars().count() > MAX_CHAIN_ANCHOR_FIELD_CHARS {
            return Err(MajikSignatureError::validation(
                format!("chainAnchors[{index}].{name} must be a non-empty bounded string"),
                Some("chainAnchors"),
            ));
        }
    }
    if anchor.version != 2 {
        return Err(MajikSignatureError::validation(
            format!("chainAnchors[{index}].version must be 2"),
            Some("chainAnchors.version"),
        ));
    }
    MajikHash::from_json(&anchor.digest)?;
    if let Some(confirmed_at) = anchor.confirmed_at.as_deref() {
        validate_canonical_timestamp(confirmed_at, "chainAnchors.confirmedAt")?;
    }
    Ok(())
}

fn validate_seal(
    seal: &EnvelopeSealV2,
    signatures: &[crate::protocol::v2::types::MajikSignatureV2JSON],
    policy: Option<&EnvelopePolicyDataV2>,
) -> R<()> {
    if seal.payload_version != 1 && seal.payload_version != 2 {
        return Err(MajikSignatureError::validation(
            "Seal payloadVersion must be 1 or 2",
            Some("seal.payloadVersion"),
        ));
    }
    validate_canonical_timestamp(&seal.timestamp, "seal.timestamp")?;
    validate_fingerprint(&seal.sealed_by, "seal.sealedBy")?;
    MajikHash::from_json(&seal.hash)?;
    if !signatures.iter().any(|signature| signature.signer_id == seal.sealed_by) {
        return Err(MajikSignatureError::validation(
            "The recorded sealer must be one of the envelope signers",
            Some("seal.sealedBy"),
        ));
    }
    if seal.payload_version == 1 && signatures.iter().any(|signature| signature.payload_version != 1) {
        return Err(MajikSignatureError::validation(
            "A migrated v1 seal may only contain migrated v1 signature records",
            Some("seal.payloadVersion"),
        ));
    }
    if let Some(policy) = policy {
        let restricted = matches!(policy.signers, EnvelopeSignerRuleV2::Allowlist { .. })
            || !matches!(policy.algorithms, EnvelopeAlgorithmRuleV2::Open);
        if restricted && policy.issuer_signer_id != seal.sealed_by {
            return Err(MajikSignatureError::validation(
                "Only the envelope policy issuer may seal a restricted envelope",
                Some("seal.sealedBy"),
            ));
        }
    }
    Ok(())
}

fn canonical_seal_hash_v1(records: &[MajikSignatureV2JSON], timestamp: &str) -> R<MajikHash> {
    let mut signatories = records
        .iter()
        .map(|record| {
            let ed_public_key = record
                .keys
                .iter()
                .find(|key| key.id == "classic:ed25519")
                .map(|key| key.public_key.clone())
                .unwrap_or_default();
            let ml_dsa_public_key = record
                .keys
                .iter()
                .find(|key| key.id == "pq:ml-dsa-87")
                .map(|key| key.public_key.clone())
                .unwrap_or_default();
            CanonicalSignatoryV1 { signer_id: record.signer_id.clone(), ed_public_key, ml_dsa_public_key }
        })
        .collect::<Vec<_>>();
    signatories.sort_by(|left, right| left.signer_id.cmp(&right.signer_id));
    let body =
        serde_json::to_vec(&CanonicalSealV1 { ts: timestamp.to_string(), signatories }).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Unable to serialize legacy seal payload", error)
        })?;
    let mut bytes = Vec::with_capacity(MAJIK_SEAL_DOMAIN.len() + body.len());
    bytes.extend_from_slice(MAJIK_SEAL_DOMAIN.as_bytes());
    bytes.extend_from_slice(&body);
    Ok(MajikHash::digest(&bytes, HashAlgorithmId::Sha3_512))
}

fn canonical_seal_hash_v2(
    json: &MultiSigEnvelopeV2JSON,
    timestamp: &str,
    sealed_by: &str,
    algorithm: HashAlgorithmId,
) -> R<MajikHash> {
    let mut signatures = json.signatures.clone();
    signatures.sort_by(|left, right| left.signer_id.cmp(&right.signer_id));
    let legacy_allowlist = json.policy.as_ref().and_then(|policy| {
        if let EnvelopeSignerRuleV2::Allowlist { allowed_signers } = &policy.signers {
            (policy.version == 0).then_some(allowed_signers.as_slice())
        } else {
            None
        }
    });
    let legacy_issuer = json
        .policy
        .as_ref()
        .and_then(|policy| (policy.version == 0).then_some(policy.issuer_signer_id.as_str()));
    let version_one_policy = json.policy.as_ref().filter(|policy| policy.version == 1);
    let body = serde_json::to_vec(&CanonicalSealV2 {
        version: 2,
        timestamp,
        sealed_by,
        alg: &json.alg,
        signatures: &signatures,
        allowlist: legacy_allowlist,
        allowlist_signer_id: legacy_issuer,
        policy: version_one_policy,
        file_versions: json.file_versions.as_deref().unwrap_or_default(),
    })
    .map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to serialize V2 envelope seal payload", error)
    })?;
    let mut bytes = Vec::with_capacity("majik-seal-v2:".len() + body.len());
    bytes.extend_from_slice(b"majik-seal-v2:");
    bytes.extend_from_slice(&body);
    Ok(MajikHash::digest(&bytes, algorithm))
}

/// Strictly parsed V2 envelope with owned signature records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikSignatureEnvelopeV2 {
    json: MultiSigEnvelopeV2JSON,
    records: Vec<MajikSignatureRecordV2>,
}

impl MajikSignatureEnvelopeV2 {
    /// Hash a complete revision entry using its pinned or selected canonical algorithm.
    pub fn hash_file_version_entry(
        entry: &FileVersionV2,
        hash_algorithm: Option<HashAlgorithmId>,
    ) -> R<MajikHash> {
        let default = MajikHash::from_json(&entry.content_hash)?.alg();
        compute_file_version_entry_hash(entry, hash_algorithm.unwrap_or(default))
    }

    /// Hash an ordered revision chain, defaulting to the last content-hash algorithm.
    pub fn hash_file_version_chain(
        entries: &[FileVersionV2],
        hash_algorithm: Option<HashAlgorithmId>,
    ) -> R<MajikHash> {
        compute_file_version_chain_hash(entries, hash_algorithm)
    }

    /// Hash a canonicalized signer allowlist.
    pub fn hash_allowlist(
        allowlist: &[ExpectedSignerV2],
        hash_algorithm: Option<HashAlgorithmId>,
    ) -> R<MajikHash> {
        compute_allowlist_hash(allowlist, hash_algorithm.unwrap_or(HashAlgorithmId::Sha256))
    }

    /// Hash a normalized version-1 policy together with the issuer's exact algorithms.
    pub fn hash_policy(
        policy: &EnvelopePolicyDataV2,
        issuer_algorithms: &[String],
        hash_algorithm: Option<HashAlgorithmId>,
    ) -> R<MajikHash> {
        compute_policy_hash(policy, issuer_algorithms, hash_algorithm.unwrap_or(HashAlgorithmId::Sha256))
    }

    /// Construct an empty V2 envelope with no signature or policy metadata.
    pub fn empty() -> Self {
        Self {
            json: MultiSigEnvelopeV2JSON {
                version: 2,
                alg: Vec::new(),
                policy: None,
                signatures: Vec::new(),
                seal: None,
                chain_anchors: None,
                file_versions: None,
            },
            records: Vec::new(),
        }
    }

    /// Parse a typed V2 JSON envelope and validate every signature record.
    ///
    /// The top-level algorithm list must exactly equal the sorted union of the
    /// algorithms declared by all signer records. This prevents a caller from
    /// hiding, adding, or reordering an algorithm at the envelope boundary.
    pub fn from_json(mut input: MultiSigEnvelopeV2JSON) -> R<Self> {
        if input.version != 2 {
            return Err(MajikSignatureError::validation("V2 envelope version must be 2", Some("version")));
        }

        if let Some(policy) = input.policy.take() {
            input.policy = Some(canonical_policy(&policy)?);
        }
        let serialized = serde_json::to_vec(&input).map_err(|error| {
            MajikSignatureError::serialization_with_cause(
                "Failed to serialize V2 envelope for size validation",
                error,
            )
        })?;
        if serialized.len() > MAX_ENVELOPE_BYTES {
            return Err(MajikSignatureError::serialization("V2 envelope exceeds the maximum supported size"));
        }
        if input.signatures.len() > MAX_SIGNATURES_PER_ENVELOPE {
            return Err(MajikSignatureError::validation(
                "V2 envelope signature count exceeds the configured limit",
                Some("signatures"),
            ));
        }

        let file_versions = input.file_versions.as_deref().unwrap_or_default();
        validate_file_versions(file_versions)?;
        if let Some(seal) = input.seal.as_ref() {
            validate_seal(seal, &input.signatures, input.policy.as_ref())?;
        }
        let anchors = input.chain_anchors.as_deref().unwrap_or_default();
        if anchors.len() > crate::core::constants::MAX_CHAIN_ANCHORS {
            return Err(MajikSignatureError::validation(
                "chainAnchors exceeds the configured maximum",
                Some("chainAnchors"),
            ));
        }
        if !anchors.is_empty() && input.seal.is_none() {
            return Err(MajikSignatureError::validation(
                "Chain anchors require a sealed envelope",
                Some("chainAnchors"),
            ));
        }
        let mut anchor_ids = HashSet::with_capacity(anchors.len());
        for (index, anchor) in anchors.iter().enumerate() {
            validate_anchor(anchor, index)?;
            if !anchor_ids.insert(anchor.id.as_str()) {
                return Err(MajikSignatureError::validation(
                    "Chain anchor IDs must be unique",
                    Some("chainAnchors"),
                ));
            }
            let seal = input.seal.as_ref().expect("non-empty anchors require seal");
            if !MajikHash::from_json(&anchor.digest)?.equals(&MajikHash::from_json(&seal.hash)?) {
                return Err(MajikSignatureError::validation(
                    "Every chain anchor must reference the current envelope seal",
                    Some("chainAnchors.digest"),
                ));
            }
        }

        let mut signer_ids = HashSet::with_capacity(input.signatures.len());
        let mut algorithms = HashSet::new();
        let mut records = Vec::with_capacity(input.signatures.len());

        for (index, signature_json) in input.signatures.iter().cloned().enumerate() {
            let record = MajikSignatureRecordV2::from_json(signature_json).map_err(|error| {
                MajikSignatureError::validation(
                    format!("V2 envelope signature at index {index} is invalid: {error}"),
                    Some("signatures"),
                )
            })?;

            if !signer_ids.insert(record.signer_id().to_string()) {
                return Err(MajikSignatureError::validation(
                    "V2 envelope contains duplicate signer identities",
                    Some("signatures"),
                ));
            }

            algorithms.extend(record.algorithms());
            records.push(record);
        }

        let mut derived_algorithms: Vec<String> = algorithms.into_iter().collect();
        derived_algorithms.sort();

        if input.alg != derived_algorithms {
            return Err(MajikSignatureError::validation(
                "V2 envelope alg must equal the sorted union of signer algorithms",
                Some("alg"),
            ));
        }

        let envelope = Self { json: input, records };
        let version_integrity = envelope.verify_version_chain_integrity();
        if !version_integrity.valid {
            return Err(MajikSignatureError::validation(
                version_integrity.reason.unwrap_or_else(|| "V2 file-version chain is invalid".into()),
                Some("fileVersions"),
            ));
        }
        if !envelope.records.is_empty() {
            let policy_integrity = envelope.verify_policy_integrity();
            if !policy_integrity.valid {
                return Err(MajikSignatureError::validation(
                    policy_integrity.reason.unwrap_or_else(|| "V2 envelope policy is invalid".into()),
                    Some("policy"),
                ));
            }
        }
        Ok(envelope)
    }

    /// Parse a JSON string while enforcing a byte limit before deserialization.
    pub fn from_json_str(input: &str) -> R<Self> {
        if input.len() > MAX_ENVELOPE_BYTES {
            return Err(MajikSignatureError::serialization(
                "V2 envelope JSON exceeds the maximum supported size",
            ));
        }
        let value: MultiSigEnvelopeV2JSON = serde_json::from_str(input).map_err(|error| {
            MajikSignatureError::serialization_with_cause("V2 envelope payload is not valid JSON", error)
        })?;
        Self::from_json(value)
    }

    /// Migrate a validated legacy V1 envelope into the V2 logical model.
    ///
    /// Signature values are retained as payloadVersion 1 records. This keeps
    /// their original canonical signing bytes and verification semantics intact.
    /// No signer is asked to re-sign existing evidence.
    pub fn from_legacy_json(input: &crate::protocol::v1::types::MultiSigEnvelope) -> R<Self> {
        let legacy = MajikSignatureEnvelope::from_json(input)?.to_json();

        let records =
            legacy.signatures.iter().map(MajikSignatureRecordV2::from_legacy_json).collect::<R<Vec<_>>>()?;
        let signatures = records.iter().map(MajikSignatureRecordV2::to_json).collect::<Vec<_>>();

        let mut algorithm_set = HashSet::new();
        for record in &signatures {
            for signature in &record.signatures {
                algorithm_set.insert(signature.alg.clone());
            }
        }
        let mut algorithms = algorithm_set.into_iter().collect::<Vec<_>>();
        algorithms.sort();

        let policy = match (legacy.allowlist.as_ref(), legacy.allowlist_signer_id.as_deref()) {
            (Some(allowlist), Some(issuer_signer_id)) => {
                let allowed_signers = allowlist
                    .iter()
                    .map(|signer| {
                        let mut keys = vec![
                            crate::protocol::v2::types::SignerKeyEntry {
                                id: "classic:ed25519".to_string(),
                                public_key: signer.ed_public_key.clone(),
                            },
                            crate::protocol::v2::types::SignerKeyEntry {
                                id: "pq:ml-dsa-87".to_string(),
                                public_key: signer.ml_dsa_public_key.clone(),
                            },
                        ];
                        keys.sort_by(|left, right| left.id.cmp(&right.id));
                        ExpectedSignerV2 { signer_id: signer.signer_id.clone(), keys }
                    })
                    .collect::<Vec<_>>();
                Some(EnvelopePolicyDataV2 {
                    version: 0,
                    issuer_signer_id: issuer_signer_id.to_string(),
                    signers: EnvelopeSignerRuleV2::Allowlist { allowed_signers },
                    algorithms: EnvelopeAlgorithmRuleV2::Open,
                })
            }
            (None, None) => None,
            _ => {
                return Err(MajikSignatureError::validation(
                    "Legacy allowlist and allowlistSignerId must be supplied together",
                    Some("allowlist"),
                ))
            }
        };

        let seal = match (
            legacy.seal_hash.as_deref(),
            legacy.seal_timestamp.as_deref(),
            legacy.sealed_by.as_deref(),
        ) {
            (Some(hash), Some(timestamp), Some(sealed_by)) => Some(EnvelopeSealV2 {
                hash: MajikHash::from_legacy_hex(hash, HashAlgorithmId::Sha3_512)?.to_json(),
                timestamp: timestamp.to_string(),
                sealed_by: sealed_by.to_string(),
                payload_version: 1,
            }),
            (None, None, None) => None,
            _ => {
                return Err(MajikSignatureError::validation(
                    "Legacy envelope contains incomplete seal metadata",
                    Some("seal"),
                ))
            }
        };

        let chain_anchors = legacy
            .chain_anchors
            .as_ref()
            .map(|anchors| {
                anchors
                    .iter()
                    .map(|anchor| {
                        Ok(ChainAnchorV2 {
                            version: 2,
                            id: anchor.id.clone(),
                            chain: anchor.payload.chain.clone(),
                            network: anchor.payload.network.clone(),
                            digest: MajikHash::from_legacy_hex(
                                &anchor.payload.digest.value,
                                HashAlgorithmId::Sha3_512,
                            )?
                            .to_json(),
                            memo: anchor.memo.clone(),
                            tx_signature: anchor.tx_signature.clone(),
                            slot: anchor.slot,
                            block_time: anchor.block_time,
                            confirmed_at: anchor.confirmed_at.clone(),
                            status: anchor.status,
                        })
                    })
                    .collect::<R<Vec<_>>>()
            })
            .transpose()?;

        let file_versions = legacy
            .file_versions
            .as_ref()
            .map(|versions| {
                versions
                    .iter()
                    .map(|entry| {
                        Ok(FileVersionV2 {
                            hash_version: 1,
                            version: u64::from(entry.version),
                            timestamp: entry.timestamp.clone(),
                            content_hash: MajikHash::from_legacy_base64(
                                &entry.content_hash,
                                HashAlgorithmId::Sha256,
                            )?
                            .to_json(),
                            previous_version_hash: entry
                                .previous_version_hash
                                .as_deref()
                                .map(|value| {
                                    MajikHash::from_legacy_base64(value, HashAlgorithmId::Sha256)
                                        .map(|hash| hash.to_json())
                                })
                                .transpose()?,
                            created_by: entry.created_by.clone(),
                            message: entry.message.clone(),
                        })
                    })
                    .collect::<R<Vec<_>>>()
            })
            .transpose()?;

        Self::from_json(MultiSigEnvelopeV2JSON {
            version: 2,
            alg: algorithms,
            policy,
            signatures,
            seal,
            chain_anchors,
            file_versions,
        })
    }

    /// Return a detached JSON snapshot of the envelope.
    pub fn to_json(&self) -> MultiSigEnvelopeV2JSON {
        self.json.clone()
    }

    /// Encode this V2 envelope into the TypeScript-compatible CBOR wire map.
    pub fn to_cbor(&self) -> R<Vec<u8>> {
        let mut fields = vec![
            ("version", cbor_uint(2)),
            ("alg", Value::Array(self.json.alg.iter().map(|id| cbor_text(id)).collect())),
            (
                "signatures",
                Value::Array(
                    self.records
                        .iter()
                        .map(|record| {
                            let bytes = record.to_cbor()?;
                            decode_cbor(&bytes).map_err(|error| {
                                MajikSignatureError::serialization_with_cause(
                                    "Unable to decode encoded V2 signature CBOR",
                                    error,
                                )
                            })
                        })
                        .collect::<R<Vec<_>>>()?,
                ),
            ),
        ];
        if let Some(policy) = self.json.policy.as_ref() {
            fields.push(("policy", cbor_policy_to_value(policy)?));
        }
        if let Some(seal) = self.json.seal.as_ref() {
            fields.push((
                "seal",
                cbor_map(vec![
                    ("hash", cbor_hash_to_value(&seal.hash)?),
                    ("timestamp", cbor_text(&seal.timestamp)),
                    ("sealedBy", cbor_bytes_from_base64(&seal.sealed_by, "seal.sealedBy")?),
                    ("payloadVersion", cbor_uint(seal.payload_version as u64)),
                ]),
            ));
        }
        if let Some(anchors) = self.json.chain_anchors.as_ref() {
            fields.push((
                "chainAnchors",
                Value::Array(anchors.iter().map(cbor_chain_anchor_to_value).collect::<R<Vec<_>>>()?),
            ));
        }
        if let Some(versions) = self.json.file_versions.as_ref() {
            fields.push((
                "fileVersions",
                Value::Array(versions.iter().map(cbor_file_version_to_value).collect::<R<Vec<_>>>()?),
            ));
        }
        let bytes = encode_cbor(&cbor_map(fields)).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Unable to encode V2 envelope CBOR", error)
        })?;
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(MajikSignatureError::serialization(
                "V2 envelope CBOR exceeds the configured size limit",
            ));
        }
        Ok(bytes)
    }

    /// Decode and validate a TypeScript-compatible V2 CBOR envelope.
    pub fn from_cbor(input: &[u8]) -> R<Self> {
        if input.is_empty() || input.len() > MAX_ENVELOPE_BYTES {
            return Err(MajikSignatureError::serialization(
                "V2 envelope CBOR is empty or exceeds the configured size limit",
            ));
        }
        let value = decode_cbor(input).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Malformed V2 envelope CBOR", error)
        })?;
        cbor_check_keys(
            &value,
            &["version", "alg", "policy", "signatures", "seal", "chainAnchors", "fileVersions"],
            "V2 envelope",
        )?;
        let version =
            cbor_required_u64(cbor_required(&value, "version", "V2 envelope")?, "V2 envelope.version")?;
        if version != 2 {
            return Err(MajikSignatureError::serialization("V2 envelope CBOR version must be 2"));
        }
        let algorithms = match cbor_required(&value, "alg", "V2 envelope")? {
            Value::Array(values) => values
                .iter()
                .map(|item| cbor_required_text(item, "V2 envelope.alg[]"))
                .collect::<R<Vec<_>>>()?,
            _ => return Err(MajikSignatureError::serialization("V2 envelope.alg must be an array")),
        };
        let signatures = match cbor_required(&value, "signatures", "V2 envelope")? {
            Value::Array(values) => {
                values.iter().map(|item| signature_cbor_value_to_json(item, 0)).collect::<R<Vec<_>>>()?
            }
            _ => return Err(MajikSignatureError::serialization("V2 envelope.signatures must be an array")),
        };
        let policy = cbor_get(&value, "policy", "V2 envelope")?.map(cbor_policy_from_value).transpose()?;
        let seal = cbor_get(&value, "seal", "V2 envelope")?
            .map(|seal| {
                cbor_check_keys(seal, &["hash", "timestamp", "sealedBy", "payloadVersion"], "seal")?;
                Ok(EnvelopeSealV2 {
                    hash: cbor_hash_from_value(cbor_required(seal, "hash", "seal")?, "seal.hash")?,
                    timestamp: cbor_required_text(
                        cbor_required(seal, "timestamp", "seal")?,
                        "seal.timestamp",
                    )?,
                    sealed_by: cbor_bytes_to_base64(
                        cbor_required(seal, "sealedBy", "seal")?,
                        "seal.sealedBy",
                    )?,
                    payload_version: u8::try_from(cbor_required_u64(
                        cbor_required(seal, "payloadVersion", "seal")?,
                        "seal.payloadVersion",
                    )?)
                    .map_err(|_| MajikSignatureError::serialization("seal.payloadVersion exceeds u8"))?,
                })
            })
            .transpose()?;
        let chain_anchors = cbor_get(&value, "chainAnchors", "V2 envelope")?
            .map(|items| {
                let Value::Array(items) = items else {
                    return Err(MajikSignatureError::serialization(
                        "V2 envelope.chainAnchors must be an array",
                    ));
                };
                items.iter().map(cbor_chain_anchor_from_value).collect::<R<Vec<_>>>()
            })
            .transpose()?;
        let file_versions = cbor_get(&value, "fileVersions", "V2 envelope")?
            .map(|items| {
                let Value::Array(items) = items else {
                    return Err(MajikSignatureError::serialization(
                        "V2 envelope.fileVersions must be an array",
                    ));
                };
                items.iter().map(cbor_file_version_from_value).collect::<R<Vec<_>>>()
            })
            .transpose()?;
        Self::from_json(MultiSigEnvelopeV2JSON {
            version: 2,
            alg: algorithms,
            policy,
            signatures,
            seal,
            chain_anchors,
            file_versions,
        })
    }

    /// Serialize this envelope as Base64-encoded UTF-8 JSON without a container header.
    pub fn serialize(&self) -> R<String> {
        let bytes = serde_json::to_vec(&self.json).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Unable to serialize V2 envelope JSON", error)
        })?;
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(MajikSignatureError::serialization(
                "V2 envelope JSON exceeds the configured size limit",
            ));
        }
        Ok(B64.encode(bytes))
    }

    /// Deserialize the Base64 JSON representation emitted by serialize().
    pub fn deserialize(input: &str) -> R<Self> {
        if input.is_empty() || input.len() > MAX_ENVELOPE_BYTES * 2 {
            return Err(MajikSignatureError::serialization(
                "Serialized envelope is empty or exceeds the configured size limit",
            ));
        }
        let bytes = B64.decode(input).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Serialized envelope is malformed Base64", error)
        })?;
        if B64.encode(&bytes) != input || bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(MajikSignatureError::serialization(
                "Serialized envelope must use bounded canonical Base64",
            ));
        }
        let json: MultiSigEnvelopeV2JSON = serde_json::from_slice(&bytes).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Decoded envelope is not valid V2 JSON", error)
        })?;
        Self::from_json(json)
    }

    /// Encode this envelope as a self-identifying MJKSIG v2 CBOR container.
    pub fn to_mjksig_bytes(&self) -> R<Vec<u8>> {
        let payload = self.to_cbor()?;
        let length = u32::try_from(payload.len()).map_err(|_| {
            MajikSignatureError::serialization("MJKSIG V2 payload exceeds the 32-bit container limit")
        })?;
        let mut output = Vec::with_capacity(MJKSIG_HEADER_LEN + payload.len());
        output.extend_from_slice(&MJKSIG_MAGIC);
        output.push(MJKSIG_VERSION);
        output.push(0);
        output.extend_from_slice(&length.to_be_bytes());
        output.extend_from_slice(&payload);
        Ok(output)
    }

    /// Alias for to_mjksig_bytes(); Rust returns the raw container bytes.
    pub fn to_mjksig(&self) -> R<Vec<u8>> {
        self.to_mjksig_bytes()
    }

    /// Parse a legacy V1 JSON/CBOR or current V2 CBOR MJKSIG container.
    pub fn from_mjksig(raw: &[u8]) -> R<Self> {
        if raw.len() > MAX_ENVELOPE_BYTES + MJKSIG_HEADER_LEN {
            return Err(MajikSignatureError::serialization(
                "MJKSIG input exceeds the configured envelope size limit",
            ));
        }
        if raw.len() < MJKSIG_HEADER_LEN + 1 || raw[..MJKSIG_MAGIC_LEN] != MJKSIG_MAGIC {
            return Err(MajikSignatureError::serialization("Malformed MJKSIG header"));
        }
        let container_version = raw[MJKSIG_MAGIC_LEN];
        if !MJKSIG_SUPPORTED_VERSIONS.contains(&container_version) {
            return Err(MajikSignatureError::serialization(format!(
                "Unsupported MJKSIG container version: {container_version}"
            )));
        }
        if raw[MJKSIG_MAGIC_LEN + 1] != 0 {
            return Err(MajikSignatureError::serialization(
                "Malformed MJKSIG: reserved header byte must be zero",
            ));
        }
        let length_offset = MJKSIG_MAGIC_LEN + 2;
        let payload_length = u32::from_be_bytes([
            raw[length_offset],
            raw[length_offset + 1],
            raw[length_offset + 2],
            raw[length_offset + 3],
        ]) as usize;
        if payload_length == 0 || payload_length > MAX_ENVELOPE_BYTES {
            return Err(MajikSignatureError::serialization("Malformed MJKSIG: invalid payload length"));
        }
        let end = MJKSIG_HEADER_LEN
            .checked_add(payload_length)
            .ok_or_else(|| MajikSignatureError::serialization("Malformed MJKSIG: payload length overflow"))?;
        if end != raw.len() {
            return Err(MajikSignatureError::serialization(if end > raw.len() {
                "Malformed MJKSIG: declared payload length exceeds input"
            } else {
                "Malformed MJKSIG: unexpected trailing bytes"
            }));
        }

        if container_version == crate::core::constants::MJKSIG_JSON_VERSION {
            let legacy = MajikSignatureEnvelope::from_mjksig(raw)?;
            return Self::from_legacy_json(&legacy.to_json());
        }

        let payload = &raw[MJKSIG_HEADER_LEN..end];
        let value = decode_cbor(payload).map_err(|error| {
            MajikSignatureError::serialization_with_cause("MJKSIG CBOR payload is malformed", error)
        })?;
        let logical_version =
            cbor_required_u64(cbor_required(&value, "version", "MJKSIG payload")?, "MJKSIG payload.version")?;
        if logical_version == 2 {
            Self::from_cbor(payload)
        } else if logical_version == 1 {
            let legacy = MajikSignatureEnvelope::from_mjksig(raw)?;
            Self::from_legacy_json(&legacy.to_json())
        } else {
            Err(MajikSignatureError::serialization(format!(
                "Unsupported MJKSIG logical version: {logical_version}"
            )))
        }
    }

    /// Return the validated signature records in envelope order.
    pub fn signatures(&self) -> &[MajikSignatureRecordV2] {
        &self.records
    }

    /// Return the V2 envelope schema version.
    pub fn version(&self) -> u8 {
        self.json.version
    }

    /// Return the normalized issuer policy, if configured.
    pub fn policy(&self) -> Option<&EnvelopePolicyDataV2> {
        self.json.policy.as_ref()
    }

    /// Return the signer allowlist for the legacy/current allowlist policy.
    pub fn allowlist(&self) -> Option<&[ExpectedSignerV2]> {
        match self.json.policy.as_ref().map(|policy| &policy.signers) {
            Some(EnvelopeSignerRuleV2::Allowlist { allowed_signers }) => Some(allowed_signers),
            _ => None,
        }
    }

    /// Return the issuer fingerprint associated with the allowlist policy.
    pub fn allowlist_signer_id(&self) -> Option<&str> {
        self.allowlist()
            .and_then(|_| self.json.policy.as_ref().map(|policy| policy.issuer_signer_id.as_str()))
    }

    /// Return the effective algorithm choices under the issuer policy.
    ///
    /// Before the issuer signs, this returns the policy's selectable set. Once
    /// the issuer record is present, the result is intersected with the exact
    /// algorithm profile committed by that record.
    pub fn allowed_signing_algorithms(&self) -> Vec<String> {
        let all_registered = SignatureHandlerRegistry::list()
            .iter()
            .map(|algorithm| algorithm.id.to_string())
            .collect::<Vec<_>>();
        let Some(policy) = self.json.policy.as_ref() else {
            return all_registered;
        };
        if policy.version == 0 {
            return all_registered;
        }

        let mut allowed = match &policy.algorithms {
            EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms } => allowed_algorithms.clone(),
            EnvelopeAlgorithmRuleV2::Issuer | EnvelopeAlgorithmRuleV2::Open => all_registered,
        };
        if let Some(issuer) = self.records.iter().find(|record| record.signer_id() == policy.issuer_signer_id)
        {
            let issuer_algorithms = issuer.algorithms();
            allowed.retain(|algorithm| issuer_algorithms.contains(algorithm));
        }
        allowed.sort();
        allowed.dedup();
        allowed
    }

    /// Return the sorted union of algorithms used by the contained records.
    pub fn algorithms(&self) -> &[String] {
        &self.json.alg
    }

    /// Return the optional seal metadata.
    pub fn seal(&self) -> Option<&EnvelopeSealV2> {
        self.json.seal.as_ref()
    }

    /// Return external chain-anchor evidence associated with this envelope.
    pub fn chain_anchors(&self) -> &[ChainAnchorV2] {
        self.json.chain_anchors.as_deref().unwrap_or_default()
    }

    /// Return the ordered file-revision history associated with this envelope.
    pub fn file_versions(&self) -> &[FileVersionV2] {
        self.json.file_versions.as_deref().unwrap_or_default()
    }

    /// Whether this envelope restricts signer admission to an explicit allowlist.
    pub fn has_allowlist(&self) -> bool {
        self.allowlist().is_some_and(|entries| !entries.is_empty())
    }

    /// Whether this envelope represents a restricted multi-signer policy.
    pub fn is_multi_sig(&self) -> bool {
        self.allowlist().is_some_and(|entries| entries.len() > 1)
    }

    /// Whether more than one signature record is present.
    pub fn has_multiple_signatories(&self) -> bool {
        self.records.len() > 1
    }

    /// Find the first V2 signature record belonging to a signer.
    pub fn find_signature(&self, signer_id: &str) -> Option<&MajikSignatureRecordV2> {
        self.records.iter().find(|record| record.signer_id() == signer_id)
    }

    /// Whether a fingerprint is the policy issuer.
    pub fn is_issuer(&self, signer_id: &str) -> bool {
        self.json.policy.as_ref().is_some_and(|policy| policy.issuer_signer_id == signer_id)
    }

    /// Whether the envelope is ready for its first signer.
    pub fn is_first_signer(&self) -> bool {
        self.records.is_empty()
    }

    /// Whether the provided signer is the first signer already recorded.
    pub fn is_first_signer_id(&self, signer_id: &str) -> bool {
        self.records.first().is_some_and(|record| record.signer_id() == signer_id)
    }

    /// Check allowlist membership and exact algorithm-indexed public-key equality.
    pub fn check_allowlist(&self, signer: &ExpectedSignerV2) -> AllowlistCheckResultV2 {
        let Some(allowed) = self.allowlist() else {
            return AllowlistCheckResultV2 { permitted: true, entry: None };
        };
        let found = allowed.iter().find(|candidate| {
            if candidate.signer_id != signer.signer_id || candidate.keys.len() != signer.keys.len() {
                return false;
            }
            let mut expected = candidate.keys.clone();
            let mut supplied = signer.keys.clone();
            expected.sort_by(|left, right| left.id.cmp(&right.id));
            supplied.sort_by(|left, right| left.id.cmp(&right.id));
            expected == supplied
        });
        AllowlistCheckResultV2 { permitted: found.is_some(), entry: found.cloned() }
    }

    /// Enforce the complete V2 signing policy for a prospective signer.
    pub fn assert_can_sign(&self, signer: &ExpectedSignerV2) -> R<()> {
        if self.is_sealed() {
            return Err(MajikSignatureError::validation(
                "Cannot append a signature to a sealed V2 envelope",
                Some("seal"),
            ));
        }

        if self.allowlist().is_some() && !self.check_allowlist(signer).permitted {
            return Err(MajikSignatureError::validation(
                "Signer identity or exact public-key set is not present in the envelope policy",
                Some("policy.signers"),
            ));
        }

        let Some(policy) = self.json.policy.as_ref() else {
            return Ok(());
        };
        if policy.version == 0 {
            return Ok(());
        }

        let issuer = self.records.iter().find(|record| record.signer_id() == policy.issuer_signer_id);
        let Some(issuer) = issuer else {
            if signer.signer_id != policy.issuer_signer_id {
                return Err(MajikSignatureError::validation(
                    "Only the policy issuer may create the first envelope signature",
                    Some("policy.issuerSignerId"),
                ));
            }
            if let EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms } = &policy.algorithms {
                if signer.keys.iter().any(|key| !allowed_algorithms.contains(&key.id)) {
                    return Err(MajikSignatureError::validation(
                        "Issuer selected an algorithm outside policy.algorithms.allowedAlgorithms",
                        Some("policy.algorithms"),
                    ));
                }
            }
            return Ok(());
        };

        match &policy.algorithms {
            EnvelopeAlgorithmRuleV2::Issuer => {
                let requested = signer.keys.iter().map(|entry| entry.id.as_str()).collect::<HashSet<_>>();
                let committed = issuer.algorithms().into_iter().collect::<HashSet<_>>();
                if requested != committed.iter().map(String::as_str).collect::<HashSet<_>>() {
                    return Err(MajikSignatureError::validation(
                        "Every succeeding signer must use the exact algorithm set selected by the issuer",
                        Some("policy.algorithms"),
                    ));
                }
            }
            EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms } => {
                if signer.keys.iter().any(|entry| !allowed_algorithms.contains(&entry.id)) {
                    return Err(MajikSignatureError::validation(
                        "Signer selected an algorithm outside policy.algorithms.allowedAlgorithms",
                        Some("policy.algorithms"),
                    ));
                }
            }
            EnvelopeAlgorithmRuleV2::Open => {}
        }
        Ok(())
    }

    /// Check whether a signer may append a signature without mutating the envelope.
    pub fn can_sign(&self, signer: &ExpectedSignerV2) -> CanSignResultV2 {
        match self.assert_can_sign(signer) {
            Ok(()) => CanSignResultV2 { permitted: true, reason: None },
            Err(error) => CanSignResultV2 { permitted: false, reason: Some(error.to_string()) },
        }
    }

    /// Resolve expected and observed signatories without claiming to verify their signatures.
    pub fn get_signatories(&self, _filter: Option<SignatoriesFilterV2>) -> Option<SignatoriesResultV2> {
        let mut all = Vec::<SignatoryInfoV2>::new();
        if let Some(allowlist) = self.allowlist() {
            for expected in allowlist {
                let signature = self.find_signature(&expected.signer_id);
                let item = SignatoryInfoV2 {
                    signer_id: expected.signer_id.clone(),
                    keys: expected.keys.clone(),
                    has_signed: signature.is_some(),
                    signed_at: signature.map(|record| record.timestamp().to_string()),
                };
                if let Some(index) = all.iter().position(|current| current.signer_id == item.signer_id) {
                    all[index] = item;
                } else {
                    all.push(item);
                }
            }
        }
        for record in &self.records {
            if !all.iter().any(|entry| entry.signer_id == record.signer_id()) {
                all.push(SignatoryInfoV2 {
                    signer_id: record.signer_id().to_string(),
                    keys: record.keys().to_vec(),
                    has_signed: true,
                    signed_at: Some(record.timestamp().to_string()),
                });
            }
        }
        if all.is_empty() {
            return None;
        }
        let signed = all.iter().filter(|entry| entry.has_signed).cloned().collect();
        let pending = all.iter().filter(|entry| !entry.has_signed).cloned().collect();
        Some(SignatoriesResultV2 { all, signed, pending })
    }

    /// Resolve the policy issuer, or the first observed signer for an open envelope.
    pub fn resolve_issuer(&self) -> Option<SignatoryInfoV2> {
        let issuer_id = self
            .json
            .policy
            .as_ref()
            .map(|policy| policy.issuer_signer_id.as_str())
            .or_else(|| self.records.first().map(|record| record.signer_id()))?;
        self.get_signatories(None)?.all.into_iter().find(|entry| entry.signer_id == issuer_id)
    }

    /// Return signer, policy, revision, seal, and signing-state metadata in one snapshot.
    pub fn get_envelope_info(&self) -> EnvelopeInfoV2 {
        let signatories = self.get_signatories(None);
        EnvelopeInfoV2 {
            is_multi_sig: self.is_multi_sig(),
            has_multiple_signatories: self.has_multiple_signatories(),
            is_sealed: self.is_sealed(),
            seal_info: self.json.seal.as_ref().map(|seal| SealInfoV2 {
                valid: true,
                hash: seal.hash.clone(),
                timestamp: seal.timestamp.clone(),
                sealed_by: seal.sealed_by.clone(),
            }),
            issuer: self.resolve_issuer(),
            signatories,
            allowlist: self.allowlist().map(|entries| entries.to_vec()),
            signature_count: self.records.len(),
            policy_integrity: self.verify_policy_integrity(),
            version_chain_integrity: self.verify_version_chain_integrity(),
            seal_integrity: if self.is_sealed() {
                self.verify_seal()
            } else {
                IntegrityResultV2 { valid: true, reason: None }
            },
        }
    }

    /// Whether this envelope is eligible to receive an external chain-anchor record.
    pub fn can_anchor(&self) -> CanSignResultV2 {
        if !self.is_sealed() {
            return CanSignResultV2 {
                permitted: false,
                reason: Some("Cannot anchor an envelope before it is sealed".into()),
            };
        }
        if self.chain_anchors().len() >= crate::core::constants::MAX_CHAIN_ANCHORS {
            return CanSignResultV2 {
                permitted: false,
                reason: Some("Envelope has reached the configured chain-anchor limit".into()),
            };
        }
        let seal = self.verify_seal();
        if !seal.valid {
            return CanSignResultV2 { permitted: false, reason: seal.reason };
        }
        CanSignResultV2 { permitted: true, reason: None }
    }

    /// Verify every signature record's signed revision reference against the chain.
    pub fn verify_signature_revision_integrity(&self) -> IntegrityResultV2 {
        let versions = self.file_versions();
        if versions.is_empty() {
            return IntegrityResultV2 { valid: true, reason: None };
        }
        for record in &self.records {
            let digest = match record.content_hash() {
                Ok(value) => value,
                Err(error) => return IntegrityResultV2 { valid: false, reason: Some(error.to_string()) },
            };
            let candidates = versions
                .iter()
                .enumerate()
                .filter(|(_, version)| {
                    MajikHash::from_json(&version.content_hash).is_ok_and(|value| value.equals(&digest))
                })
                .collect::<Vec<_>>();
            if candidates.is_empty() {
                return IntegrityResultV2 {
                    valid: false,
                    reason: Some(format!("No fileVersions entry matches signer {}", record.signer_id())),
                };
            }
            let signature_json = record.to_json();
            let matched = candidates.iter().any(|(index, version)| {
                if version.created_by.as_deref().is_some_and(|creator| creator != record.signer_id()) {
                    return false;
                }
                if let Some(chain_hash_json) = signature_json.version_chain_hash.as_ref() {
                    let Ok(algorithm) = HashAlgorithmId::parse(&chain_hash_json.alg) else { return false };
                    let Ok(expected) = Self::hash_file_version_chain(&versions[..=*index], Some(algorithm))
                    else {
                        return false;
                    };
                    let Ok(actual) = MajikHash::from_json(chain_hash_json) else { return false };
                    expected.equals(&actual)
                } else {
                    record.payload_version() == 1 && version.timestamp == record.timestamp()
                }
            });
            if !matched {
                return IntegrityResultV2 {
                    valid: false,
                    reason: Some(format!(
                        "Signer {} has an invalid or missing revision-chain commitment",
                        record.signer_id()
                    )),
                };
            }
            if record.payload_version() == 2 && signature_json.version_chain_hash.is_none() {
                return IntegrityResultV2 {
                    valid: false,
                    reason: Some(format!("V2 signer {} is missing versionChainHash", record.signer_id())),
                };
            }
        }
        IntegrityResultV2 { valid: true, reason: None }
    }

    /// Revalidate this model from its detached JSON representation.
    pub fn validate(&self) -> R<()> {
        Self::from_json(self.json.clone()).map(|_| ())
    }

    /// Return whether the envelope passes structural validation.
    pub fn is_valid(&self) -> bool {
        self.validate().is_ok()
    }

    /// Recompute the deprecated V2 allowlist commitment, when an allowlist exists.
    pub fn computed_allowlist_hash(&self) -> R<Option<MajikHash>> {
        let Some(allowlist) = self.allowlist() else {
            return Ok(None);
        };
        let existing_algorithm =
            self.records.iter().find_map(|record| record.to_json().allowlist_hash.map(|hash| hash.alg));
        let algorithm = existing_algorithm
            .as_deref()
            .map(HashAlgorithmId::parse)
            .transpose()?
            .unwrap_or(HashAlgorithmId::Sha256);
        Self::hash_allowlist(allowlist, Some(algorithm)).map(Some)
    }

    /// Preserve the original Rust V2 API: return seal verification status when a seal exists.
    pub fn get_seal_info(&self) -> Option<IntegrityResultV2> {
        self.json.seal.as_ref().map(|_| self.verify_seal())
    }

    /// Return structural seal metadata without recomputing the seal digest.
    pub fn get_seal_metadata(&self) -> Option<SealInfoV2> {
        self.json.seal.as_ref().map(|seal| SealInfoV2 {
            valid: true,
            hash: seal.hash.clone(),
            timestamp: seal.timestamp.clone(),
            sealed_by: seal.sealed_by.clone(),
        })
    }

    /// Whether the envelope currently contains a seal record.
    ///
    /// This is a structural indicator only; it does not verify the seal.
    pub fn is_sealed(&self) -> bool {
        self.json.seal.is_some()
    }

    /// Append a signature immutably, rejecting sealed or policy-managed envelopes.
    ///
    /// Policy-aware signing must use the full V2 policy implementation. This
    /// base API refuses to append to policy-bearing envelopes rather than
    /// bypassing signer or algorithm authorization.
    pub fn with_signature(&self, signature: &MajikSignatureRecordV2) -> R<Self> {
        let signature_json = signature.to_json();
        if self.is_sealed() {
            return Err(MajikSignatureError::validation(
                "Cannot append a signature to a sealed V2 envelope",
                Some("seal"),
            ));
        }
        if let Some(policy) = self.json.policy.as_ref() {
            if policy.version == 0 && signature_json.policy_hash.is_some() {
                return Err(MajikSignatureError::validation(
                    "Legacy V2 allowlist signatures must not include policyHash",
                    Some("policyHash"),
                ));
            }
            if policy.version == 1 && signature.signer_id() == policy.issuer_signer_id {
                if signature_json.policy_hash.is_none() {
                    return Err(MajikSignatureError::validation(
                        "The issuer signature must include policyHash",
                        Some("policyHash"),
                    ));
                }
            } else if signature_json.policy_hash.is_some() {
                return Err(MajikSignatureError::validation(
                    "Only the issuer signature may carry policyHash",
                    Some("policyHash"),
                ));
            }
            if policy.version == 0
                && signature_json.allowlist_hash.is_none()
                && signature.signer_id() == policy.issuer_signer_id
            {
                return Err(MajikSignatureError::validation(
                    "Legacy allowlist issuer signature must include allowlistHash",
                    Some("allowlistHash"),
                ));
            }
            if let EnvelopeSignerRuleV2::Allowlist { allowed_signers } = &policy.signers {
                let expected = allowed_signers
                    .iter()
                    .find(|entry| entry.signer_id == signature.signer_id())
                    .ok_or_else(|| {
                        MajikSignatureError::validation(
                            "Signer is not present in envelope.policy.signers.allowedSigners",
                            Some("policy.signers"),
                        )
                    })?;
                let mut expected_keys = expected.keys.clone();
                let mut actual_keys = signature_json.keys.clone();
                expected_keys.sort_by(|left, right| left.id.cmp(&right.id));
                actual_keys.sort_by(|left, right| left.id.cmp(&right.id));
                if expected_keys != actual_keys {
                    return Err(MajikSignatureError::validation(
                        "Signer public keys do not match envelope.policy.signers.allowedSigners",
                        Some("policy.signers"),
                    ));
                }
            }
            if policy.version == 1
                && !self.records.iter().any(|record| record.signer_id() == policy.issuer_signer_id)
                && signature.signer_id() != policy.issuer_signer_id
            {
                return Err(MajikSignatureError::validation(
                    "The envelope policy issuer must sign first",
                    Some("policy.issuerSignerId"),
                ));
            }
        }
        let mut next = self.json.clone();
        // TypeScript withSignature() replaces a prior record from the same
        // signer. Rebuild the aggregate algorithm set from the resulting
        // records so algorithms used only by the replaced record are removed.
        next.signatures.retain(|entry| entry.signer_id != signature.signer_id());
        if next.signatures.len() >= MAX_SIGNATURES_PER_ENVELOPE {
            return Err(MajikSignatureError::validation(
                "V2 envelope signature count exceeds the configured limit",
                Some("signatures"),
            ));
        }
        next.signatures.push(signature_json);
        next.signatures.sort_by(|left, right| left.signer_id.cmp(&right.signer_id));
        let mut algorithms = next
            .signatures
            .iter()
            .flat_map(|record| record.signatures.iter().map(|entry| entry.alg.clone()))
            .collect::<Vec<_>>();
        algorithms.sort();
        algorithms.dedup();
        next.alg = algorithms;
        Self::from_json(next)
    }

    /// Add a sequential, hash-linked revision without mutating the current envelope.
    pub fn with_file_version(&self, input: FileVersionV2Input) -> R<Self> {
        if self.is_sealed() {
            return Err(MajikSignatureError::validation(
                "Cannot add a file version to a sealed V2 envelope",
                Some("seal"),
            ));
        }
        let versions = self.json.file_versions.as_deref().unwrap_or_default();
        if versions.len() >= MAX_FILE_VERSIONS {
            return Err(MajikSignatureError::validation(
                "fileVersions exceeds the configured maximum",
                Some("fileVersions"),
            ));
        }
        let expected_version = versions.len() as u64 + 1;
        if input.version != expected_version {
            return Err(MajikSignatureError::validation(
                format!("FileVersion.version must be {expected_version}"),
                Some("fileVersions.version"),
            ));
        }
        validate_canonical_timestamp(&input.timestamp, "fileVersions.timestamp")?;
        let content_hash = MajikHash::from_json(&input.content_hash)?.to_json();
        let supplied_previous = input.previous_version_hash.as_ref().map(MajikHash::from_json).transpose()?;
        match versions.last() {
            Some(previous) => {
                let algorithm = supplied_previous
                    .as_ref()
                    .map(|hash| hash.alg())
                    .unwrap_or(MajikHash::from_json(&content_hash)?.alg());
                let expected = compute_file_version_entry_hash(previous, algorithm)?;
                if !supplied_previous.as_ref().is_some_and(|provided| expected.equals(provided)) {
                    return Err(MajikSignatureError::validation(
                        "FileVersion.previousVersionHash does not link to the current revision",
                        Some("fileVersions.previousVersionHash"),
                    ));
                }
            }
            None if supplied_previous.is_some() => {
                return Err(MajikSignatureError::validation(
                    "First file version must not have previousVersionHash",
                    Some("fileVersions.previousVersionHash"),
                ));
            }
            None => {}
        }
        let entry = FileVersionV2 {
            hash_version: 2,
            version: input.version,
            timestamp: input.timestamp,
            content_hash,
            previous_version_hash: supplied_previous.map(|hash| hash.to_json()),
            created_by: input.created_by,
            message: input.message,
        };
        let mut next = self.json.clone();
        let mut updated = versions.to_vec();
        updated.push(entry);
        next.file_versions = Some(updated);
        Self::from_json(next)
    }

    /// Recompute every revision link and every signature's version-chain commitment.
    pub fn verify_version_chain_integrity(&self) -> IntegrityResultV2 {
        let entries = self.json.file_versions.as_deref().unwrap_or_default();
        if let Err(error) = validate_file_versions(entries) {
            return IntegrityResultV2 { valid: false, reason: Some(error.to_string()) };
        }
        for signature in &self.json.signatures {
            let Some(chain_hash_json) = signature.version_chain_hash.as_ref() else {
                continue;
            };
            let mut matching_index = None;
            for (index, revision) in entries.iter().enumerate() {
                let same_hash = match (
                    MajikHash::from_json(&revision.content_hash),
                    MajikHash::from_json(&signature.content_hash),
                ) {
                    (Ok(left), Ok(right)) => left.equals(&right),
                    _ => false,
                };
                if revision.timestamp == signature.timestamp
                    && revision.created_by.as_deref() == Some(signature.signer_id.as_str())
                    && same_hash
                {
                    matching_index = Some(index);
                }
            }
            let Some(index) = matching_index else {
                return IntegrityResultV2 {
                    valid: false,
                    reason: Some(format!(
                        "No fileVersions entry matches the version-chain commitment for signer {}",
                        signature.signer_id
                    )),
                };
            };
            let algorithm = match HashAlgorithmId::parse(&chain_hash_json.alg) {
                Ok(algorithm) => algorithm,
                Err(error) => return IntegrityResultV2 { valid: false, reason: Some(error.to_string()) },
            };
            let expected = match compute_file_version_chain_hash(&entries[..=index], Some(algorithm)) {
                Ok(hash) => hash,
                Err(error) => return IntegrityResultV2 { valid: false, reason: Some(error.to_string()) },
            };
            let actual = match MajikHash::from_json(chain_hash_json) {
                Ok(hash) => hash,
                Err(error) => return IntegrityResultV2 { valid: false, reason: Some(error.to_string()) },
            };
            if !expected.equals(&actual) {
                return IntegrityResultV2 {
                    valid: false,
                    reason: Some(format!("versionChainHash mismatch for signer {}", signature.signer_id)),
                };
            }
        }
        IntegrityResultV2 { valid: true, reason: None }
    }

    /// Apply an envelope integrity seal, committing to records and revision history.
    pub fn with_seal(
        &self,
        sealed_by: &str,
        timestamp: &str,
        hash_algorithm: Option<HashAlgorithmId>,
    ) -> R<Self> {
        if self.is_sealed() {
            return Err(MajikSignatureError::validation("Envelope is already sealed", Some("seal")));
        }
        if self.records.is_empty() {
            return Err(MajikSignatureError::validation(
                "Cannot seal an unsigned envelope",
                Some("signatures"),
            ));
        }
        validate_canonical_timestamp(timestamp, "seal.timestamp")?;
        validate_fingerprint(sealed_by, "seal.sealedBy")?;
        if let Some(policy) = &self.json.policy {
            let restricted = matches!(policy.signers, EnvelopeSignerRuleV2::Allowlist { .. })
                || !matches!(policy.algorithms, EnvelopeAlgorithmRuleV2::Open);
            if restricted && policy.issuer_signer_id != sealed_by {
                return Err(MajikSignatureError::validation(
                    "Only the envelope policy issuer may seal a restricted envelope",
                    Some("seal.sealedBy"),
                ));
            }
        }
        if !self.json.signatures.iter().any(|signature| signature.signer_id == sealed_by) {
            return Err(MajikSignatureError::validation(
                "The sealer must be one of the envelope's signers",
                Some("seal.sealedBy"),
            ));
        }
        let hash = canonical_seal_hash_v2(
            &self.json,
            timestamp,
            sealed_by,
            hash_algorithm.unwrap_or(HashAlgorithmId::Sha3_512),
        )?;
        let mut next = self.json.clone();
        next.seal = Some(EnvelopeSealV2 {
            hash: hash.to_json(),
            timestamp: timestamp.to_string(),
            sealed_by: sealed_by.to_string(),
            payload_version: 2,
        });
        Self::from_json(next)
    }

    /// Recompute the retained V1 or V2 seal commitment.
    pub fn verify_seal(&self) -> IntegrityResultV2 {
        let Some(seal) = self.json.seal.as_ref() else {
            return IntegrityResultV2 { valid: false, reason: Some("Envelope is not sealed".into()) };
        };
        let expected = if seal.payload_version == 1 {
            canonical_seal_hash_v1(&self.json.signatures, &seal.timestamp)
        } else {
            let algorithm = match HashAlgorithmId::parse(&seal.hash.alg) {
                Ok(algorithm) => algorithm,
                Err(error) => return IntegrityResultV2 { valid: false, reason: Some(error.to_string()) },
            };
            canonical_seal_hash_v2(&self.json, &seal.timestamp, &seal.sealed_by, algorithm)
        };
        let expected = match expected {
            Ok(hash) => hash,
            Err(error) => return IntegrityResultV2 { valid: false, reason: Some(error.to_string()) },
        };
        let actual = match MajikHash::from_json(&seal.hash) {
            Ok(hash) => hash,
            Err(error) => return IntegrityResultV2 { valid: false, reason: Some(error.to_string()) },
        };
        if expected.equals(&actual) {
            IntegrityResultV2 { valid: true, reason: None }
        } else {
            IntegrityResultV2 {
                valid: false,
                reason: Some("Seal hash does not match the canonical envelope state".into()),
            }
        }
    }

    /// Add or replace an external chain-anchor record after matching the seal digest.
    pub fn with_chain_anchor(&self, input: ChainAnchorV2) -> R<Self> {
        let seal = self.json.seal.as_ref().ok_or_else(|| {
            MajikSignatureError::validation("Envelope must be sealed before anchoring", Some("seal"))
        })?;
        if input.version != 2 {
            return Err(MajikSignatureError::validation(
                "Chain anchor version must be 2",
                Some("chainAnchors.version"),
            ));
        }
        let digest = MajikHash::from_json(&input.digest)?;
        if !digest.equals(&MajikHash::from_json(&seal.hash)?) {
            return Err(MajikSignatureError::validation(
                "Chain anchor digest does not match the current seal",
                Some("chainAnchors.digest"),
            ));
        }
        validate_anchor(&input, 0)?;
        let mut anchors = self.json.chain_anchors.clone().unwrap_or_default();
        anchors.retain(|entry| entry.id != input.id);
        anchors.push(input);
        let mut next = self.json.clone();
        next.chain_anchors = Some(anchors);
        Self::from_json(next)
    }

    /// Validate the issuer policy commitment and all signer/algorithm restrictions.
    pub fn verify_policy_integrity(&self) -> PolicyIntegrityV2 {
        let Some(policy) = self.json.policy.as_ref() else {
            let contains_commitment = self.json.signatures.iter().any(|entry| entry.policy_hash.is_some());
            return PolicyIntegrityV2 {
                valid: !contains_commitment,
                reason: contains_commitment
                    .then(|| "A signature contains policyHash but the envelope has no policy".into()),
                ..PolicyIntegrityV2::default()
            };
        };
        let base =
            |valid: bool, reason: Option<String>, issuer_algorithms: Option<Vec<String>>| PolicyIntegrityV2 {
                valid,
                policy_version: Some(policy.version),
                issuer_signer_id: Some(policy.issuer_signer_id.clone()),
                issuer_algorithms,
                reason,
            };
        if self.json.signatures.is_empty() {
            return base(true, None, None);
        }
        let Some(issuer) =
            self.json.signatures.iter().find(|entry| entry.signer_id == policy.issuer_signer_id)
        else {
            return base(false, Some("The envelope policy issuer signature is missing".into()), None);
        };
        let allowed = match &policy.signers {
            EnvelopeSignerRuleV2::Open => None,
            EnvelopeSignerRuleV2::Allowlist { allowed_signers } => Some(allowed_signers.as_slice()),
        };
        if policy.version == 0 {
            if self.json.signatures.iter().any(|entry| entry.policy_hash.is_some()) {
                return base(
                    false,
                    Some("Legacy V2 allowlist records must not contain policyHash".into()),
                    None,
                );
            }
            let Some(allowlist_hash_json) = issuer.allowlist_hash.as_ref() else {
                return base(
                    false,
                    Some("Legacy allowlist issuer signature is missing allowlistHash".into()),
                    None,
                );
            };
            let expected = if issuer.payload_version == 1 {
                let mut signers = allowed
                    .unwrap_or_default()
                    .iter()
                    .map(|entry| {
                        let ed = entry
                            .keys
                            .iter()
                            .find(|key| key.id == "classic:ed25519")
                            .map(|key| key.public_key.clone())
                            .unwrap_or_default();
                        let ml = entry
                            .keys
                            .iter()
                            .find(|key| key.id == "pq:ml-dsa-87")
                            .map(|key| key.public_key.clone())
                            .unwrap_or_default();
                        CanonicalSignatoryV1 {
                            signer_id: entry.signer_id.clone(),
                            ed_public_key: ed,
                            ml_dsa_public_key: ml,
                        }
                    })
                    .collect::<Vec<_>>();
                signers.sort_by(|left, right| left.signer_id.cmp(&right.signer_id));
                let bytes = match serde_json::to_vec(&signers) {
                    Ok(bytes) => bytes,
                    Err(error) => return base(false, Some(error.to_string()), None),
                };
                MajikHash::digest(&bytes, HashAlgorithmId::Sha256)
            } else {
                let algorithm = match HashAlgorithmId::parse(&allowlist_hash_json.alg) {
                    Ok(value) => value,
                    Err(error) => return base(false, Some(error.to_string()), None),
                };
                match compute_allowlist_hash(allowed.unwrap_or_default(), algorithm) {
                    Ok(hash) => hash,
                    Err(error) => return base(false, Some(error.to_string()), None),
                }
            };
            let actual = match MajikHash::from_json(allowlist_hash_json) {
                Ok(value) => value,
                Err(error) => return base(false, Some(error.to_string()), None),
            };
            if !expected.equals(&actual) {
                return base(
                    false,
                    Some("Legacy allowlist hash does not match the issuer signed commitment".into()),
                    None,
                );
            }
            for signature in &self.json.signatures {
                if let Err(error) = self.assert_signer_allowed(signature, allowed) {
                    return base(false, Some(error.to_string()), None);
                }
            }
            return base(true, None, None);
        }
        let Some(policy_hash_json) = issuer.policy_hash.as_ref() else {
            return base(
                false,
                Some("The issuer signature is missing the envelope policy commitment".into()),
                Some(issuer.signatures.iter().map(|item| item.alg.clone()).collect()),
            );
        };
        let algorithm = match HashAlgorithmId::parse(&policy_hash_json.alg) {
            Ok(value) => value,
            Err(error) => return base(false, Some(error.to_string()), None),
        };
        let expected = match compute_policy_hash(
            policy,
            &issuer.signatures.iter().map(|entry| entry.alg.clone()).collect::<Vec<_>>(),
            algorithm,
        ) {
            Ok(value) => value,
            Err(error) => return base(false, Some(error.to_string()), None),
        };
        let actual = match MajikHash::from_json(policy_hash_json) {
            Ok(value) => value,
            Err(error) => return base(false, Some(error.to_string()), None),
        };
        if !expected.equals(&actual) {
            return base(
                false,
                Some("Envelope policy does not match the issuer signed commitment".into()),
                Some(issuer.signatures.iter().map(|item| item.alg.clone()).collect()),
            );
        }
        for signature in &self.json.signatures {
            if signature.signer_id != issuer.signer_id && signature.policy_hash.is_some() {
                return base(
                    false,
                    Some("Only the issuer signature may carry policyHash".into()),
                    Some(issuer.signatures.iter().map(|item| item.alg.clone()).collect()),
                );
            }
            if let Err(error) = self.assert_signer_allowed(signature, allowed) {
                return base(
                    false,
                    Some(error.to_string()),
                    Some(issuer.signatures.iter().map(|item| item.alg.clone()).collect()),
                );
            }
            match &policy.algorithms {
                EnvelopeAlgorithmRuleV2::Issuer => {
                    let mut expected_algorithms =
                        issuer.signatures.iter().map(|entry| entry.alg.clone()).collect::<Vec<_>>();
                    let mut actual_algorithms =
                        signature.signatures.iter().map(|entry| entry.alg.clone()).collect::<Vec<_>>();
                    expected_algorithms.sort();
                    actual_algorithms.sort();
                    if expected_algorithms != actual_algorithms {
                        return base(false, Some("Every succeeding signer must use the exact algorithm set selected by the issuer".into()), Some(expected_algorithms));
                    }
                }
                EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms } => {
                    if signature.signatures.iter().any(|entry| !allowed_algorithms.contains(&entry.alg)) {
                        return base(
                            false,
                            Some(
                                "Signer selected an algorithm outside policy.algorithms.allowedAlgorithms"
                                    .into(),
                            ),
                            Some(issuer.signatures.iter().map(|item| item.alg.clone()).collect()),
                        );
                    }
                }
                EnvelopeAlgorithmRuleV2::Open => {}
            }
        }
        base(true, None, Some(issuer.signatures.iter().map(|item| item.alg.clone()).collect()))
    }

    fn assert_signer_allowed(
        &self,
        signature: &crate::protocol::v2::types::MajikSignatureV2JSON,
        allowed: Option<&[ExpectedSignerV2]>,
    ) -> R<()> {
        let Some(allowed) = allowed else { return Ok(()) };
        let expected =
            allowed.iter().find(|entry| entry.signer_id == signature.signer_id).ok_or_else(|| {
                MajikSignatureError::validation(
                    "Signer is not present in envelope.policy.signers.allowedSigners",
                    Some("policy.signers"),
                )
            })?;
        let mut expected_keys = expected.keys.clone();
        let mut actual_keys = signature.keys.clone();
        expected_keys.sort_by(|left, right| left.id.cmp(&right.id));
        actual_keys.sort_by(|left, right| left.id.cmp(&right.id));
        if expected_keys != actual_keys {
            return Err(MajikSignatureError::validation(
                "Signer public keys do not match envelope.policy.signers.allowedSigners",
                Some("policy.signers.allowedSigners"),
            ));
        }
        Ok(())
    }

    /// Create a new envelope with a version-1 issuer-authenticated policy.
    pub fn with_policy(&self, options: EnvelopePolicyOptionsV2, issuer_signer_id: &str) -> R<Self> {
        if !self.records.is_empty() || self.json.policy.is_some() {
            return Err(MajikSignatureError::validation(
                "A policy can only be established before the first signature",
                Some("policy"),
            ));
        }
        let policy = EnvelopePolicyDataV2 {
            version: 1,
            issuer_signer_id: issuer_signer_id.to_string(),
            signers: options.signers,
            algorithms: options.algorithms,
        };
        let normalized = canonical_policy(&policy)?;
        let mut next = self.json.clone();
        next.policy = Some(normalized);
        Self::from_json(next)
    }

    /// Compatibility builder for the legacy version-0 signer allowlist policy.
    pub fn with_allowlist(&self, allowlist: &[ExpectedSignerV2], issuer_signer_id: &str) -> R<Self> {
        if !self.records.is_empty() || self.json.policy.is_some() {
            return Err(MajikSignatureError::validation(
                "A policy can only be established before the first signature",
                Some("policy"),
            ));
        }
        let policy = EnvelopePolicyDataV2 {
            version: 0,
            issuer_signer_id: issuer_signer_id.to_string(),
            signers: EnvelopeSignerRuleV2::Allowlist { allowed_signers: allowlist.to_vec() },
            algorithms: EnvelopeAlgorithmRuleV2::Open,
        };
        let normalized = canonical_policy(&policy)?;
        let mut next = self.json.clone();
        next.policy = Some(normalized);
        Self::from_json(next)
    }

    /// Verify each signature against an independently supplied trusted signer map.
    ///
    /// This verifies signer records only. It does not verify an envelope policy,
    /// seal, chain anchor, or revision chain; callers must not treat this result
    /// as a substitute for those separate checks.
    pub fn verify_signatures(
        &self,
        content: &[u8],
        trusted_signers: &HashMap<String, ExpectedSignerV2>,
        now: Option<Timestamp>,
    ) -> R<Vec<VerificationResultV2>> {
        if self.records.is_empty() {
            return Err(MajikSignatureError::validation(
                "Cannot verify an envelope without signatures",
                Some("signatures"),
            ));
        }

        let mut results = Vec::with_capacity(self.records.len());
        for record in &self.records {
            let trusted = trusted_signers.get(record.signer_id()).ok_or_else(|| {
                MajikSignatureError::validation(
                    format!("No trusted public keys were supplied for signer {}", record.signer_id()),
                    Some("expectedSigner"),
                )
            })?;
            if trusted.signer_id != record.signer_id() {
                return Err(MajikSignatureError::validation(
                    "Trusted signer map key does not match the trusted signer identity",
                    Some("expectedSigner"),
                ));
            }
            results.push(record.verify(content, trusted, now)?);
        }
        Ok(results)
    }
}

impl crate::core::implementations::VersionedEnvelopeContract for MajikSignatureEnvelopeV2 {
    fn protocol_version(&self) -> crate::core::implementations::ProtocolVersion {
        crate::core::implementations::ProtocolVersion::V2
    }
    fn signature_count(&self) -> usize {
        self.signatures().len()
    }
    fn algorithms(&self) -> Vec<String> {
        MajikSignatureEnvelopeV2::algorithms(self).to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_empty_v2_envelope_with_empty_algorithm_union() {
        let envelope = MajikSignatureEnvelopeV2::empty();
        let json = envelope.to_json();
        assert_eq!(json.version, 2);
        assert!(json.alg.is_empty());
        assert!(json.signatures.is_empty());
        assert!(!envelope.is_sealed());
    }

    #[test]
    fn rejects_envelope_algorithm_union_mismatch() {
        let mut json = MajikSignatureEnvelopeV2::empty().to_json();
        json.alg.push("classic:ed25519".into());
        let error = MajikSignatureEnvelopeV2::from_json(json).unwrap_err();
        assert!(error.to_string().contains("sorted union"));
    }
}

