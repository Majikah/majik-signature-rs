//! Bounded structural inspection for Majik Signature artifacts.
//!
//! This is the Rust counterpart of `utils/inspection.ts`. Byte-slice inputs
//! replace the TypeScript Blob/Uint8Array/ArrayBuffer union. Default inspection
//! reads only the fixed-size container header; optional validation delegates
//! to the existing versioned readers. Neither mode establishes signer trust.

use crate::core::constants::{
    MAX_ENVELOPE_BYTES, MAX_MJKSMAP_BYTES, MJKSIG_CBOR_VERSION, MJKSIG_HEADER_LEN, MJKSIG_JSON_VERSION,
    MJKSIG_MAGIC, MJKSIG_MAGIC_LEN, MJKSIG_SUPPORTED_VERSIONS, MJKSMAP_CBOR_VERSION, MJKSMAP_HEADER_LEN,
    MJKSMAP_JSON_VERSION, MJKSMAP_MAGIC, MJKSMAP_MAGIC_LEN, MJKSMAP_SUPPORTED_VERSIONS,
};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::protocol::v1::envelope::MajikSignatureEnvelope;
use crate::protocol::v1::mjksmap::MajikSignatureMap;
use crate::protocol::v1::signature::MajikSignature as MajikSignatureRecordV1;
use crate::protocol::v1::types::{MajikSignatureJSON, MjksMapJSON, MultiSigEnvelope};
use crate::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use crate::protocol::v2::mjksmap::MajikSignatureMapV2;
use crate::protocol::v2::mjksmap::MjksMapV2Input;
use crate::protocol::v2::signature::MajikSignatureRecordV2;
use serde::Serialize;

/// Detected artifact category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MajikArtifactKind {
    /// Standalone signature record.
    Signature,
    /// Logical multi-signature envelope.
    Envelope,
    /// Detached `.mjksig` envelope container.
    Mjksig,
    /// Detached `.mjksmap` batch manifest container.
    Mjksmap,
    /// Unrecognized input.
    Unknown,
}

/// Physical container payload encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MajikArtifactEncoding {
    /// In-memory object representation.
    Object,
    /// UTF-8 JSON payload (container version 1).
    Json,
    /// CBOR payload (container version 2).
    Cbor,
    /// No supported encoding could be identified.
    Unknown,
}

/// Result of optional full-payload validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MajikArtifactValidation {
    /// Header inspection only; payload parsing was not requested.
    NotRequested,
    /// The versioned Rust reader accepted the complete payload.
    Valid,
    /// Header or full-payload validation failed.
    Invalid,
}

/// Input forms accepted by the unified artifact inspector.
///
/// This mirrors the TypeScript inspector's model/object/JSON/binary dispatch,
/// while using Rust-native byte slices instead of JavaScript Blob and
/// ArrayBuffer values.
pub enum MajikArtifactInput<'a> {
    /// A binary MJKSIG or MJKSMAP container.
    Binary(&'a [u8]),
    /// A parsed JSON object representation.
    Json(&'a serde_json::Value),
    /// UTF-8 JSON text.
    JsonText(&'a str),
    /// A validated V1 signature-record instance.
    SignatureV1(&'a MajikSignatureRecordV1),
    /// A validated V2 signature-record instance.
    SignatureV2(&'a MajikSignatureRecordV2),
    /// A V1 multi-signature envelope instance.
    EnvelopeV1(&'a MajikSignatureEnvelope),
    /// A V2 multi-signature envelope instance.
    EnvelopeV2(&'a MajikSignatureEnvelopeV2),
    /// A V1 MJKSMAP manifest instance.
    MjksmapV1(&'a MajikSignatureMap),
    /// A V2 MJKSMAP manifest instance.
    MjksmapV2(&'a MajikSignatureMapV2),
}

/// Structural inspection result. It deliberately says nothing about signer or TSA trust.
#[derive(Debug, Clone, PartialEq)]
pub struct MajikArtifactInspection {
    /// Detected logical artifact kind, such as signature, envelope, or manifest.
    pub kind: MajikArtifactKind,
    /// Detected representation encoding, such as JSON or CBOR.
    pub encoding: MajikArtifactEncoding,
    /// Container version, when the inspected input is a recognized binary container.
    pub container_version: Option<u8>,
    /// Logical schema version, when it can be read from the artifact.
    pub schema_version: Option<f64>,
    /// Whether the detected artifact kind and version are supported by this crate.
    pub supported: bool,
    /// Structural validation outcome requested by the caller.
    pub validation: MajikArtifactValidation,
    /// Size of the inspected input in bytes.
    pub size: usize,
    /// Diagnostic parsing or validation error, when one occurred.
    pub error: Option<String>,
}

impl MajikArtifactInspection {
    fn unknown(size: usize, validate: bool) -> Self {
        Self {
            kind: MajikArtifactKind::Unknown,
            encoding: MajikArtifactEncoding::Unknown,
            container_version: None,
            schema_version: None,
            supported: false,
            validation: if validate {
                MajikArtifactValidation::Invalid
            } else {
                MajikArtifactValidation::NotRequested
            },
            size,
            error: if validate {
                Some("No recognized Majik Signature magic bytes".to_string())
            } else {
                None
            },
        }
    }

    fn invalid(
        kind: MajikArtifactKind,
        encoding: MajikArtifactEncoding,
        version: u8,
        size: usize,
        error: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            encoding,
            container_version: Some(version),
            schema_version: None,
            supported: false,
            validation: MajikArtifactValidation::Invalid,
            size,
            error: Some(error.into()),
        }
    }
}

/// Inspect a binary MJKSIG or MJKSMAP container.
///
/// The header is always checked for magic, supported encoding version, reserved
/// byte, declared payload bounds, and exact input length. Set `validate_payload`
/// to invoke the complete V1 readers. This does not verify any signature.
pub fn inspect_majik_artifact(input: &[u8], validate_payload: bool) -> MajikArtifactInspection {
    let size = input.len();
    let is_signature = input.len() >= MJKSIG_MAGIC_LEN && input[..MJKSIG_MAGIC_LEN] == MJKSIG_MAGIC;
    let is_map = input.len() >= MJKSMAP_MAGIC_LEN && input[..MJKSMAP_MAGIC_LEN] == MJKSMAP_MAGIC;
    if !is_signature && !is_map {
        return MajikArtifactInspection::unknown(size, validate_payload);
    }

    let (kind, magic_len, header_len, max_payload, supported_versions, json_version, cbor_version) =
        if is_signature {
            (
                MajikArtifactKind::Mjksig,
                MJKSIG_MAGIC_LEN,
                MJKSIG_HEADER_LEN,
                MAX_ENVELOPE_BYTES,
                &MJKSIG_SUPPORTED_VERSIONS[..],
                MJKSIG_JSON_VERSION,
                MJKSIG_CBOR_VERSION,
            )
        } else {
            (
                MajikArtifactKind::Mjksmap,
                MJKSMAP_MAGIC_LEN,
                MJKSMAP_HEADER_LEN,
                MAX_MJKSMAP_BYTES,
                &MJKSMAP_SUPPORTED_VERSIONS[..],
                MJKSMAP_JSON_VERSION,
                MJKSMAP_CBOR_VERSION,
            )
        };

    let version = match input.get(magic_len).copied() {
        Some(value) => value,
        None => {
            return MajikArtifactInspection::invalid(
                kind,
                MajikArtifactEncoding::Unknown,
                0,
                size,
                "Container is shorter than its version header",
            );
        }
    };
    let encoding = if version == json_version {
        MajikArtifactEncoding::Json
    } else if version == cbor_version {
        MajikArtifactEncoding::Cbor
    } else {
        MajikArtifactEncoding::Unknown
    };

    if size > max_payload.saturating_add(header_len) {
        return MajikArtifactInspection::invalid(
            kind,
            encoding,
            version,
            size,
            "Container exceeds the maximum supported size",
        );
    }
    if size < header_len.saturating_add(1) {
        return MajikArtifactInspection::invalid(
            kind,
            encoding,
            version,
            size,
            "Container is shorter than its header and payload",
        );
    }
    if !supported_versions.contains(&version) {
        return MajikArtifactInspection::invalid(
            kind,
            encoding,
            version,
            size,
            format!("Unsupported container version: {version}"),
        );
    }
    if input.get(magic_len + 1).copied() != Some(0) {
        return MajikArtifactInspection::invalid(
            kind,
            encoding,
            version,
            size,
            "Reserved container header byte must be zero",
        );
    }

    let length_offset = magic_len + 2;
    let Some(length_bytes) = input.get(length_offset..length_offset + 4) else {
        return MajikArtifactInspection::invalid(
            kind,
            encoding,
            version,
            size,
            "Container header is truncated",
        );
    };
    let payload_len =
        u32::from_be_bytes([length_bytes[0], length_bytes[1], length_bytes[2], length_bytes[3]]) as usize;
    let Some(total_len) = header_len.checked_add(payload_len) else {
        return MajikArtifactInspection::invalid(
            kind,
            encoding,
            version,
            size,
            "Declared container payload length overflows",
        );
    };
    if payload_len == 0 || payload_len > max_payload || total_len != size {
        return MajikArtifactInspection::invalid(
            kind,
            encoding,
            version,
            size,
            "Declared container payload length is invalid or does not match input size",
        );
    }

    let mut result = MajikArtifactInspection {
        kind,
        encoding,
        container_version: Some(version),
        // The current Rust envelope and manifest readers normalize both
        // container encodings into their logical V1 models.
        schema_version: None,
        supported: true,
        validation: MajikArtifactValidation::NotRequested,
        size,
        error: None,
    };

    if !validate_payload {
        return result;
    }

    let validation = match kind {
        MajikArtifactKind::Mjksig => match MajikSignatureEnvelope::from_mjksig(input) {
            Ok(_) => Ok(1),
            Err(v1_error) => MajikSignatureEnvelopeV2::from_mjksig(input).map(|_| 2).map_err(|v2_error| {
                MajikSignatureError::serialization(format!(
                    "V1 parse failed: {v1_error}; V2 parse failed: {v2_error}"
                ))
            }),
        },
        MajikArtifactKind::Mjksmap => match MajikSignatureMap::from_mjksmap(input) {
            Ok(_) => Ok(1),
            Err(v1_error) => MajikSignatureMapV2::from_mjksmap(input).map(|_| 2).map_err(|v2_error| {
                MajikSignatureError::serialization(format!(
                    "V1 parse failed: {v1_error}; V2 parse failed: {v2_error}"
                ))
            }),
        },
        _ => unreachable!("non-container kinds returned above"),
    };

    match validation {
        Ok(schema_version) => {
            result.schema_version = Some(f64::from(schema_version));
            result.validation = MajikArtifactValidation::Valid;
        }
        Err(error) => {
            result.supported = false;
            result.validation = MajikArtifactValidation::Invalid;
            result.error = Some(error.to_string());
        }
    }
    result
}

fn classify_json_model(value: &serde_json::Value) -> (MajikArtifactKind, Option<f64>) {
    let Some(object) = value.as_object() else {
        return (MajikArtifactKind::Unknown, None);
    };
    // TypeScript receives every JSON number as an IEEE-754 number. Preserve
    // unsupported values (including negatives, fractions, and values > u8)
    // in the inspection result instead of erasing them during classification.
    let version = object.get("version").and_then(serde_json::Value::as_f64);
    if object.get("createdAt").and_then(serde_json::Value::as_str).is_some()
        && object.get("entries").and_then(serde_json::Value::as_array).is_some()
    {
        return (MajikArtifactKind::Mjksmap, version);
    }
    if object.get("signerId").and_then(serde_json::Value::as_str).is_some()
        && (object.get("edSignature").and_then(serde_json::Value::as_str).is_some()
            || (object.get("keys").and_then(serde_json::Value::as_array).is_some()
                && object.get("signatures").and_then(serde_json::Value::as_array).is_some()))
    {
        return (MajikArtifactKind::Signature, version);
    }
    if object.get("signatures").and_then(serde_json::Value::as_array).is_some() {
        return (MajikArtifactKind::Envelope, version);
    }
    (MajikArtifactKind::Unknown, version)
}

/// Convert JavaScript-equivalent integral schema numbers to the integer
/// representation expected by the Rust wire structs.
fn normalize_integral_schema_version(input: &serde_json::Value, version: Option<f64>) -> serde_json::Value {
    let Some(version) = version.filter(|value| *value == 1.0 || *value == 2.0) else {
        return input.clone();
    };
    let mut normalized = input.clone();
    if let Some(object) = normalized.as_object_mut() {
        object.insert("version".into(), serde_json::Value::from(version as u64));
    }
    normalized
}

/// Inspect a parsed JSON/object representation of a signature, envelope, or MJKSMAP.
///
/// This complements the binary-only header inspector and preserves the distinction
/// between a supported schema and one that has passed full structural validation.
pub fn inspect_majik_artifact_json(
    input: &serde_json::Value,
    validate_payload: bool,
) -> MajikArtifactInspection {
    let size = serde_json::to_vec(input).map(|bytes| bytes.len()).unwrap_or_default();
    let (kind, schema_version) = classify_json_model(input);
    let supported = matches!(schema_version, Some(1.0 | 2.0)) && kind != MajikArtifactKind::Unknown;
    let mut result = MajikArtifactInspection {
        kind,
        encoding: MajikArtifactEncoding::Object,
        container_version: None,
        schema_version,
        supported,
        validation: if validate_payload {
            MajikArtifactValidation::Invalid
        } else {
            MajikArtifactValidation::NotRequested
        },
        size,
        error: None,
    };
    if !validate_payload {
        return result;
    }
    if !supported {
        result.error = Some("Unsupported or unrecognized Majik Signature object model".into());
        return result;
    }

    // JS JSON.parse treats `1` and `1.0` as the same Number. Normalize only
    // supported integral schema versions for Rust's integer-backed models.
    let normalized_input = normalize_integral_schema_version(input, schema_version);
    let validation = match (kind, schema_version) {
        (MajikArtifactKind::Signature, Some(1.0)) => {
            serde_json::from_value::<MajikSignatureJSON>(normalized_input.clone())
                .map_err(|error| {
                    MajikSignatureError::serialization_with_cause("Invalid V1 signature JSON", error)
                })
                .and_then(|json| MajikSignatureRecordV1::from_json(&json).map(|_| ()))
        }
        (MajikArtifactKind::Signature, Some(2.0)) => serde_json::from_value::<
            crate::protocol::v2::types::MajikSignatureV2JSON,
        >(normalized_input.clone())
        .map_err(|error| MajikSignatureError::serialization_with_cause("Invalid V2 signature JSON", error))
        .and_then(|json| MajikSignatureRecordV2::from_json(json).map(|_| ())),
        (MajikArtifactKind::Envelope, Some(1.0)) => {
            serde_json::from_value::<MultiSigEnvelope>(normalized_input.clone())
                .map_err(|error| {
                    MajikSignatureError::serialization_with_cause("Invalid V1 envelope JSON", error)
                })
                .and_then(|json| MajikSignatureEnvelope::from_json(&json).map(|_| ()))
        }
        (MajikArtifactKind::Envelope, Some(2.0)) => serde_json::from_value::<
            crate::protocol::v2::types::MultiSigEnvelopeV2JSON,
        >(normalized_input.clone())
        .map_err(|error| MajikSignatureError::serialization_with_cause("Invalid V2 envelope JSON", error))
        .and_then(|json| MajikSignatureEnvelopeV2::from_json(json).map(|_| ())),
        (MajikArtifactKind::Mjksmap, Some(1.0)) => {
            serde_json::from_value::<MjksMapJSON>(normalized_input.clone())
                .map_err(|error| {
                    MajikSignatureError::serialization_with_cause("Invalid V1 MJKSMAP JSON", error)
                })
                .and_then(|json| MajikSignatureMap::from_json(&json).map(|_| ()))
        }
        (MajikArtifactKind::Mjksmap, Some(2.0)) => {
            serde_json::from_value::<MjksMapV2Input>(normalized_input.clone())
                .map_err(|error| {
                    MajikSignatureError::serialization_with_cause("Invalid V2 MJKSMAP JSON", error)
                })
                .and_then(MajikSignatureMapV2::from_json)
                .map(|_| ())
        }
        _ => Err(MajikSignatureError::serialization("Unsupported Majik Signature JSON model")),
    };

    match validation {
        Ok(()) => {
            result.validation = MajikArtifactValidation::Valid;
        }
        Err(error) => {
            result.supported = false;
            result.validation = MajikArtifactValidation::Invalid;
            result.error = Some(error.to_string());
        }
    }
    result
}

/// Inspect a UTF-8 JSON artifact string without requiring callers to parse it first.
///
/// This is the Rust equivalent of the TypeScript inspection overload for JSON
/// text. The returned encoding is `Json`; validation remains structural only
/// and does not establish signer or TSA trust.
pub fn inspect_majik_artifact_json_str(input: &str, validate_payload: bool) -> MajikArtifactInspection {
    let parsed = match serde_json::from_str::<serde_json::Value>(input) {
        Ok(value) => value,
        Err(error) => {
            return MajikArtifactInspection {
                kind: MajikArtifactKind::Unknown,
                encoding: MajikArtifactEncoding::Json,
                container_version: None,
                schema_version: None,
                supported: false,
                validation: MajikArtifactValidation::Invalid,
                size: input.len(),
                error: Some(error.to_string()),
            };
        }
    };

    if !parsed.is_object() {
        return MajikArtifactInspection {
            kind: MajikArtifactKind::Unknown,
            encoding: MajikArtifactEncoding::Json,
            container_version: None,
            schema_version: None,
            supported: false,
            validation: MajikArtifactValidation::Invalid,
            size: input.len(),
            error: Some("JSON root must be an object".into()),
        };
    }

    let mut result = inspect_majik_artifact_json(&parsed, validate_payload);
    result.encoding = MajikArtifactEncoding::Json;
    result.size = input.len();
    result
}

/// Inspect any Rust-native input supported by the TypeScript artifact inspector.
///
/// Typed V1/V2 models are validated through their public model validators when
/// requested. JSON and binary forms delegate to the corresponding specialized
/// inspectors. This reports structure only; it never establishes signer trust.
pub fn inspect_majik_artifact_input(
    input: MajikArtifactInput<'_>,
    validate_payload: bool,
) -> MajikArtifactInspection {
    match input {
        MajikArtifactInput::Binary(bytes) => inspect_majik_artifact(bytes, validate_payload),
        MajikArtifactInput::Json(value) => inspect_majik_artifact_json(value, validate_payload),
        MajikArtifactInput::JsonText(text) => inspect_majik_artifact_json_str(text, validate_payload),
        MajikArtifactInput::SignatureV1(value) => {
            let json = value.to_json();
            inspect_typed_instance(MajikArtifactKind::Signature, 1, &json, validate_payload, || {
                value.validate()
            })
        }
        MajikArtifactInput::SignatureV2(value) => {
            let json = value.to_json();
            inspect_typed_instance(MajikArtifactKind::Signature, 2, &json, validate_payload, || {
                value.validate()
            })
        }
        MajikArtifactInput::EnvelopeV1(value) => {
            let json = value.to_json();
            inspect_typed_instance(MajikArtifactKind::Envelope, 1, &json, validate_payload, || {
                value.validate()
            })
        }
        MajikArtifactInput::EnvelopeV2(value) => {
            let json = value.to_json();
            inspect_typed_instance(MajikArtifactKind::Envelope, 2, &json, validate_payload, || {
                MajikSignatureEnvelopeV2::from_json(json.clone()).map(|_| ())
            })
        }
        MajikArtifactInput::MjksmapV1(value) => {
            let json = value.to_json();
            inspect_typed_instance(MajikArtifactKind::Mjksmap, 1, &json, validate_payload, || {
                value.validate()
            })
        }
        MajikArtifactInput::MjksmapV2(value) => {
            let json = value.to_json();
            let input = MjksMapV2Input {
                version: json.version,
                created_at: json.created_at.clone(),
                entries: json.entries.clone(),
                hash: Some(json.hash.clone()),
            };
            inspect_typed_instance(MajikArtifactKind::Mjksmap, 2, &json, validate_payload, || {
                MajikSignatureMapV2::from_json(input).map(|_| ())
            })
        }
    }
}

fn inspect_typed_instance<T, F>(
    kind: MajikArtifactKind,
    schema_version: u8,
    model: &T,
    validate_payload: bool,
    validate: F,
) -> MajikArtifactInspection
where
    T: Serialize,
    F: FnOnce() -> MajikSignatureResult<()>,
{
    let size = serde_json::to_vec(model).map(|bytes| bytes.len()).unwrap_or_default();
    let mut result = MajikArtifactInspection {
        kind,
        encoding: MajikArtifactEncoding::Object,
        container_version: None,
        schema_version: Some(f64::from(schema_version)),
        supported: true,
        validation: MajikArtifactValidation::NotRequested,
        size,
        error: None,
    };
    if !validate_payload {
        return result;
    }
    match validate() {
        Ok(()) => result.validation = MajikArtifactValidation::Valid,
        Err(error) => {
            result.supported = false;
            result.validation = MajikArtifactValidation::Invalid;
            result.error = Some(error.to_string());
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_v2_container_schemas() {
        let signature = MajikSignatureEnvelopeV2::empty().to_mjksig_bytes().unwrap();
        let map = MajikSignatureMapV2::empty(None).unwrap().to_mjksmap_bytes().unwrap();
        let sig_result = inspect_majik_artifact(&signature, true);
        assert_eq!(sig_result.schema_version, Some(2.0));
        assert_eq!(sig_result.validation, MajikArtifactValidation::Valid);
        let map_result = inspect_majik_artifact(&map, true);
        assert_eq!(map_result.schema_version, Some(2.0));
        assert_eq!(map_result.validation, MajikArtifactValidation::Valid);
    }

    #[test]
    fn inspects_current_cbor_containers_without_full_payload_validation() {
        let signature = MajikSignatureEnvelope::empty().to_mjksig_bytes().unwrap();
        let map = MajikSignatureMap::empty().to_mjksmap_bytes();

        let sig_result = inspect_majik_artifact(&signature, false);
        assert_eq!(sig_result.kind, MajikArtifactKind::Mjksig);
        assert_eq!(sig_result.encoding, MajikArtifactEncoding::Cbor);
        assert_eq!(sig_result.container_version, Some(MJKSIG_CBOR_VERSION));
        assert_eq!(sig_result.validation, MajikArtifactValidation::NotRequested);
        assert!(sig_result.supported);

        let map_result = inspect_majik_artifact(&map, false);
        assert_eq!(map_result.kind, MajikArtifactKind::Mjksmap);
        assert_eq!(map_result.encoding, MajikArtifactEncoding::Cbor);
        assert_eq!(map_result.container_version, Some(MJKSMAP_CBOR_VERSION));
        assert_eq!(map_result.validation, MajikArtifactValidation::NotRequested);
        assert!(map_result.supported);
    }

    #[test]
    fn validates_complete_containers_through_versioned_readers() {
        let signature = MajikSignatureEnvelope::empty().to_mjksig_bytes().unwrap();
        let map = MajikSignatureMap::empty().to_mjksmap_bytes();

        let sig_result = inspect_majik_artifact(&signature, true);
        assert_eq!(sig_result.validation, MajikArtifactValidation::Valid);
        assert_eq!(sig_result.schema_version, Some(1.0));

        let map_result = inspect_majik_artifact(&map, true);
        assert_eq!(map_result.validation, MajikArtifactValidation::Valid);
        assert_eq!(map_result.schema_version, Some(1.0));
    }

    #[test]
    fn rejects_reserved_byte_and_payload_length_mismatches() {
        let valid = MajikSignatureEnvelope::empty().to_mjksig_bytes().unwrap();

        let mut reserved = valid.clone();
        reserved[MJKSIG_MAGIC_LEN + 1] = 1;
        assert_eq!(inspect_majik_artifact(&reserved, false).validation, MajikArtifactValidation::Invalid);

        let mut declared_length = valid;
        let length_offset = MJKSIG_MAGIC_LEN + 2;
        declared_length[length_offset..length_offset + 4].copy_from_slice(&0_u32.to_be_bytes());
        assert_eq!(
            inspect_majik_artifact(&declared_length, false).validation,
            MajikArtifactValidation::Invalid
        );
    }

    #[test]
    fn unknown_bytes_are_not_misclassified_as_a_majik_artifact() {
        let result = inspect_majik_artifact(b"not-a-container", true);
        assert_eq!(result.kind, MajikArtifactKind::Unknown);
        assert!(!result.supported);
        assert_eq!(result.validation, MajikArtifactValidation::Invalid);
    }
}
