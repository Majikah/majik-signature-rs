//! Safe container-encoding migration helpers.
//!
//! Logical migrations preserve the original signed payload version and never
//! re-sign content. Container-only re-encoding remains available separately.

use super::inspection::{inspect_majik_artifact, inspect_majik_artifact_json, MajikArtifactKind};
use crate::core::constants::{MJKSIG_CBOR_VERSION, MJKSMAP_CBOR_VERSION, MJKSMAP_MAGIC_LEN};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::protocol::v1::envelope::MajikSignatureEnvelope;
use crate::protocol::v1::mjksmap::MajikSignatureMap;
use crate::protocol::v1::signature::MajikSignature as MajikSignatureV1;
use crate::protocol::v1::types::{MajikSignatureJSON, MjksMapJSON, MultiSigEnvelope};
use crate::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use crate::protocol::v2::mjksmap::{MajikSignatureMapV2, MjksMapV2Input};
use crate::protocol::v2::signature::MajikSignatureRecordV2;
use crate::protocol::v2::types::{MajikSignatureV2JSON, MultiSigEnvelopeV2JSON};

type R<T> = MajikSignatureResult<T>;

/// Result of rewriting a container without changing its logical V1 schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerReencodeResult {
    /// Newly encoded container bytes.
    pub bytes: Vec<u8>,
    /// Original container encoding version.
    pub source_container_version: u8,
    /// Current CBOR container encoding version.
    pub target_container_version: u8,
    /// Logical envelope/manifest schema version; remains 1.
    pub logical_schema_version: u8,
}

/// Typed or serialized input accepted by the version-normalizing migration entry point.
///
/// JSON inputs are structurally validated before dispatch. Binary inputs must be
/// supported MJKSIG or MJKSMAP containers. Migration never verifies signer trust.
pub enum MigrationInput<'a> {
    /// A parsed JSON object or array-shaped value.
    Json(&'a serde_json::Value),
    /// UTF-8 JSON text representing a signature, envelope, or MJKSMAP.
    JsonText(&'a str),
    /// An MJKSIG or MJKSMAP binary container.
    Binary(&'a [u8]),
    /// A typed V1 signature record.
    SignatureV1(&'a MajikSignatureJSON),
    /// A typed V2 signature record.
    SignatureV2(MajikSignatureV2JSON),
    /// A typed V1 multi-signature envelope.
    EnvelopeV1(&'a MultiSigEnvelope),
    /// A typed V2 multi-signature envelope.
    EnvelopeV2(MultiSigEnvelopeV2JSON),
    /// A typed V1 MJKSMAP manifest.
    MjksmapV1(&'a MjksMapJSON),
    /// A typed V2 MJKSMAP manifest.
    MjksmapV2(MjksMapV2Input),
    /// A V1 signature object instance, preserving its original signed payload.
    SignatureV1Instance(&'a MajikSignatureV1),
    /// A validated V2 signature object instance.
    SignatureV2Instance(&'a MajikSignatureRecordV2),
    /// A V1 envelope object instance.
    EnvelopeV1Instance(&'a MajikSignatureEnvelope),
    /// A validated V2 envelope object instance.
    EnvelopeV2Instance(&'a MajikSignatureEnvelopeV2),
    /// A V1 MJKSMAP object instance.
    MjksmapV1Instance(&'a MajikSignatureMap),
    /// A validated V2 MJKSMAP object instance.
    MjksmapV2Instance(&'a MajikSignatureMapV2),
}

/// Discriminated latest-schema result, matching the TypeScript `migrateToLatest` output.
#[derive(Debug, Clone)]
pub enum MigratedMajikArtifact {
    /// A normalized V2 signature record. The original payload version is preserved.
    Signature { value: MajikSignatureRecordV2 },
    /// A normalized V2 logical envelope, without creating a file container.
    Envelope { value: MajikSignatureEnvelopeV2 },
    /// A normalized envelope and its current binary .mjksig container.
    Mjksig { value: MajikSignatureEnvelopeV2, bytes: Vec<u8> },
    /// A normalized V2 manifest; bytes are present only for binary-container input.
    Mjksmap { value: MajikSignatureMapV2, bytes: Option<Vec<u8>> },
}

/// Normalize a supported artifact into its latest logical schema.
///
/// V1 records retain their original payloadVersion and signature bytes. Binary
/// containers are always rewritten to the current CBOR representation. This is
/// a parser/migration operation only: it does not establish signer, TSA, or
/// chain-anchor trust.
pub fn migrate_to_latest(input: MigrationInput<'_>) -> R<MigratedMajikArtifact> {
    match input {
        MigrationInput::Json(value) => migrate_to_latest_json(value),
        MigrationInput::JsonText(text) => {
            let value: serde_json::Value = serde_json::from_str(text).map_err(|error| {
                MajikSignatureError::serialization_with_cause(
                    "migrate_to_latest expects valid JSON text",
                    error,
                )
            })?;
            migrate_to_latest_json(&value)
        }
        MigrationInput::Binary(bytes) => migrate_to_latest_bytes(bytes),
        MigrationInput::SignatureV1(value) => {
            migrate_signature_v1_to_v2(value).map(|value| MigratedMajikArtifact::Signature { value })
        }
        MigrationInput::SignatureV2(value) => {
            normalize_signature_v2(value).map(|value| MigratedMajikArtifact::Signature { value })
        }
        MigrationInput::EnvelopeV1(value) => {
            migrate_envelope_v1_to_v2(value).map(|value| MigratedMajikArtifact::Envelope { value })
        }
        MigrationInput::EnvelopeV2(value) => {
            MajikSignatureEnvelopeV2::from_json(value).map(|value| MigratedMajikArtifact::Envelope { value })
        }
        MigrationInput::MjksmapV1(value) => migrate_mjksmap_json_v1_to_v2(value)
            .map(|value| MigratedMajikArtifact::Mjksmap { value, bytes: None }),
        MigrationInput::MjksmapV2(value) => MajikSignatureMapV2::from_json(value)
            .map(|value| MigratedMajikArtifact::Mjksmap { value, bytes: None }),
        MigrationInput::SignatureV1Instance(value) => migrate_signature_v1_to_v2(&value.to_json())
            .map(|value| MigratedMajikArtifact::Signature { value }),
        MigrationInput::SignatureV2Instance(value) => {
            normalize_signature_v2(value.to_json()).map(|value| MigratedMajikArtifact::Signature { value })
        }
        MigrationInput::EnvelopeV1Instance(value) => {
            migrate_envelope_v1_to_v2(&value.to_json()).map(|value| MigratedMajikArtifact::Envelope { value })
        }
        MigrationInput::EnvelopeV2Instance(value) => MajikSignatureEnvelopeV2::from_json(value.to_json())
            .map(|value| MigratedMajikArtifact::Envelope { value }),
        MigrationInput::MjksmapV1Instance(value) => migrate_mjksmap_json_v1_to_v2(&value.to_json())
            .map(|value| MigratedMajikArtifact::Mjksmap { value, bytes: None }),
        MigrationInput::MjksmapV2Instance(value) => {
            let json = value.to_json();
            MajikSignatureMapV2::from_json(MjksMapV2Input {
                version: json.version,
                created_at: json.created_at,
                entries: json.entries,
                hash: Some(json.hash),
            })
            .map(|value| MigratedMajikArtifact::Mjksmap { value, bytes: None })
        }
    }
}

/// Normalize JSON object input using the same signature/envelope/map discrimination
/// rules as the TypeScript utility.
pub fn migrate_to_latest_json(input: &serde_json::Value) -> R<MigratedMajikArtifact> {
    let version = input.get("version").and_then(serde_json::Value::as_f64);
    let normalized_input = match version {
        Some(value) if value == 1.0 || value == 2.0 => {
            let mut normalized = input.clone();
            if let Some(object) = normalized.as_object_mut() {
                object.insert("version".into(), serde_json::Value::from(value as u64));
            }
            normalized
        }
        _ => input.clone(),
    };
    let inspection = inspect_majik_artifact_json(&normalized_input, true);
    if !inspection.supported {
        return Err(MajikSignatureError::serialization(
            inspection.error.unwrap_or_else(|| "Unsupported Majik Signature JSON artifact".into()),
        ));
    }
    match (inspection.kind, inspection.schema_version) {
        (MajikArtifactKind::Signature, Some(version)) if version == 1.0 => {
            let value: MajikSignatureJSON =
                serde_json::from_value(normalized_input.clone()).map_err(|error| {
                    MajikSignatureError::serialization_with_cause("Invalid V1 signature JSON", error)
                })?;
            migrate_signature_v1_to_v2(&value).map(|value| MigratedMajikArtifact::Signature { value })
        }
        (MajikArtifactKind::Signature, Some(version)) if version == 2.0 => {
            let value: MajikSignatureV2JSON =
                serde_json::from_value(normalized_input.clone()).map_err(|error| {
                    MajikSignatureError::serialization_with_cause("Invalid V2 signature JSON", error)
                })?;
            normalize_signature_v2(value).map(|value| MigratedMajikArtifact::Signature { value })
        }
        (MajikArtifactKind::Envelope, Some(version)) if version == 1.0 => {
            let value: MultiSigEnvelope =
                serde_json::from_value(normalized_input.clone()).map_err(|error| {
                    MajikSignatureError::serialization_with_cause("Invalid V1 envelope JSON", error)
                })?;
            migrate_envelope_v1_to_v2(&value).map(|value| MigratedMajikArtifact::Envelope { value })
        }
        (MajikArtifactKind::Envelope, Some(version)) if version == 2.0 => {
            let value: MultiSigEnvelopeV2JSON =
                serde_json::from_value(normalized_input.clone()).map_err(|error| {
                    MajikSignatureError::serialization_with_cause("Invalid V2 envelope JSON", error)
                })?;
            MajikSignatureEnvelopeV2::from_json(value).map(|value| MigratedMajikArtifact::Envelope { value })
        }
        (MajikArtifactKind::Mjksmap, Some(version)) if version == 1.0 => {
            let value: MjksMapJSON = serde_json::from_value(normalized_input.clone()).map_err(|error| {
                MajikSignatureError::serialization_with_cause("Invalid V1 MJKSMAP JSON", error)
            })?;
            migrate_mjksmap_json_v1_to_v2(&value)
                .map(|value| MigratedMajikArtifact::Mjksmap { value, bytes: None })
        }
        (MajikArtifactKind::Mjksmap, Some(version)) if version == 2.0 => {
            let value: MjksMapV2Input =
                serde_json::from_value(normalized_input.clone()).map_err(|error| {
                    MajikSignatureError::serialization_with_cause("Invalid V2 MJKSMAP JSON", error)
                })?;
            MajikSignatureMapV2::from_json(value)
                .map(|value| MigratedMajikArtifact::Mjksmap { value, bytes: None })
        }
        _ => Err(MajikSignatureError::serialization(
            "Unrecognized Majik Signature artifact; expected a signature, envelope, .mjksig, or MJKSMAP",
        )),
    }
}

/// Normalize a supported .mjksig or .mjksmap binary container and emit current bytes.
pub fn migrate_to_latest_bytes(input: &[u8]) -> R<MigratedMajikArtifact> {
    let inspection = inspect_majik_artifact(input, true);
    if !inspection.supported {
        return Err(MajikSignatureError::serialization(
            inspection.error.unwrap_or_else(|| "Unsupported Majik Signature binary container".into()),
        ));
    }
    match (inspection.kind, inspection.schema_version) {
        (MajikArtifactKind::Mjksig, Some(_)) => {
            let value = MajikSignatureEnvelopeV2::from_mjksig(input)?;
            let bytes = value.to_mjksig_bytes()?;
            Ok(MigratedMajikArtifact::Mjksig { value, bytes })
        }
        (MajikArtifactKind::Mjksmap, Some(version)) if version == 1.0 => {
            let bytes = migrate_mjksmap_v1_to_v2(input)?;
            let value = MajikSignatureMapV2::from_mjksmap(&bytes)?;
            Ok(MigratedMajikArtifact::Mjksmap { value, bytes: Some(bytes) })
        }
        (MajikArtifactKind::Mjksmap, Some(version)) if version == 2.0 => {
            let value = MajikSignatureMapV2::from_mjksmap(input)?;
            let bytes = value.to_mjksmap_bytes()?;
            Ok(MigratedMajikArtifact::Mjksmap { value, bytes: Some(bytes) })
        }
        _ => Err(MajikSignatureError::serialization("Unsupported Majik Signature binary artifact")),
    }
}

/// Re-encode a V1 logical MJKSIG envelope using the current CBOR container.
///
/// This operation preserves the parsed envelope fields and embedded signature
/// values. It does not upgrade the logical schema or establish signer trust.
pub fn reencode_mjksig_to_cbor(input: &[u8]) -> R<ContainerReencodeResult> {
    let source_version = MajikSignatureEnvelope::get_mjksig_version(input).ok_or_else(|| {
        MajikSignatureError::serialization("Input does not contain an MJKSIG container header")
    })?;
    let envelope = MajikSignatureEnvelope::from_mjksig(input)?;
    let bytes = envelope.to_mjksig_bytes()?;
    Ok(ContainerReencodeResult {
        bytes,
        source_container_version: source_version,
        target_container_version: MJKSIG_CBOR_VERSION,
        logical_schema_version: 1,
    })
}

/// Re-encode a V1 logical MJKSMAP manifest using the current CBOR container.
///
/// This operation preserves the parsed manifest entries and nested envelopes.
/// It does not upgrade the logical schema or verify file contents.
pub fn reencode_mjksmap_to_cbor(input: &[u8]) -> R<ContainerReencodeResult> {
    if !MajikSignatureMap::is_mjksmap(input) || input.len() <= MJKSMAP_MAGIC_LEN {
        return Err(MajikSignatureError::serialization(
            "Input does not contain a valid MJKSMAP container header",
        ));
    }
    let source_version = input[MJKSMAP_MAGIC_LEN];
    let map = MajikSignatureMap::from_mjksmap(input)?;
    let bytes = map.to_mjksmap_bytes();
    Ok(ContainerReencodeResult {
        bytes,
        source_container_version: source_version,
        target_container_version: MJKSMAP_CBOR_VERSION,
        logical_schema_version: 1,
    })
}

/// Normalize a V1 signature record into the V2 model without re-signing it.
///
/// The migrated record retains `payloadVersion: 1`, the original signature
/// bytes, and the legacy canonical-payload verification path.
pub fn migrate_signature_v1_to_v2(input: &MajikSignatureJSON) -> R<MajikSignatureRecordV2> {
    MajikSignatureRecordV2::from_legacy_json(input)
}

/// Normalize a V1 envelope into V2 while preserving signature and commitment semantics.
pub fn migrate_envelope_v1_to_v2(input: &MultiSigEnvelope) -> R<MajikSignatureEnvelopeV2> {
    MajikSignatureEnvelopeV2::from_legacy_json(input)
}

/// Normalize a V1 JSON manifest into a V2 manifest and derive a new V2 root hash.
pub fn migrate_mjksmap_json_v1_to_v2(input: &MjksMapJSON) -> R<MajikSignatureMapV2> {
    MajikSignatureMapV2::from_legacy_json(input)
}

/// Migrate a V1 .mjksig container to the current V2 logical model and CBOR bytes.
pub fn migrate_mjksig_v1_to_v2(input: &[u8]) -> R<Vec<u8>> {
    let legacy = MajikSignatureEnvelope::from_mjksig(input)?;
    migrate_envelope_v1_to_v2(&legacy.to_json())?.to_mjksig_bytes()
}

/// Migrate a V1 .mjksmap container to the current V2 logical model and CBOR bytes.
pub fn migrate_mjksmap_v1_to_v2(input: &[u8]) -> R<Vec<u8>> {
    let legacy = MajikSignatureMap::from_mjksmap(input)?;
    migrate_mjksmap_json_v1_to_v2(&legacy.to_json())?.to_mjksmap_bytes()
}

/// Normalize a parsed V2 signature record. This is validation, not a schema migration.
pub fn normalize_signature_v2(input: MajikSignatureV2JSON) -> R<MajikSignatureRecordV2> {
    MajikSignatureRecordV2::from_json(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::constants::{MJKSIG_JSON_VERSION, MJKSMAP_JSON_VERSION};
    use crate::protocol::v1::envelope::MajikSignatureEnvelope;
    use crate::protocol::v1::mjksmap::MajikSignatureMap;

    fn wrap(magic: &[u8], version: u8, payload: &[u8]) -> Vec<u8> {
        let mut bytes = magic.to_vec();
        bytes.push(version);
        bytes.push(0);
        bytes.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn migrates_empty_v1_mjksig_to_a_v2_logical_envelope() {
        let legacy = MajikSignatureEnvelope::empty();
        let input = legacy.to_mjksig_bytes().unwrap();
        let bytes = migrate_mjksig_v1_to_v2(&input).unwrap();
        let migrated = MajikSignatureEnvelopeV2::from_mjksig(&bytes).unwrap();
        assert_eq!(migrated.to_json().version, 2);
        assert!(migrated.signatures().is_empty());
    }

    #[test]
    fn migrates_empty_v1_mjksmap_and_rederives_the_v2_root_hash() {
        let legacy = MajikSignatureMap::empty();
        let input = legacy.to_mjksmap_bytes();
        let bytes = migrate_mjksmap_v1_to_v2(&input).unwrap();
        let migrated = MajikSignatureMapV2::from_mjksmap(&bytes).unwrap();
        assert_eq!(migrated.to_json().version, 2);
        assert!(migrated.entries().is_empty());
        assert!(migrated.verify_hash().unwrap());
    }

    #[test]
    fn rewrites_legacy_json_mjksig_without_changing_logical_schema() {
        let envelope = MajikSignatureEnvelope::empty();
        let json = envelope.to_json_string();
        let input = wrap(&crate::core::constants::MJKSIG_MAGIC, MJKSIG_JSON_VERSION, json.as_bytes());
        let result = reencode_mjksig_to_cbor(&input).unwrap();
        assert_eq!(result.source_container_version, MJKSIG_JSON_VERSION);
        assert_eq!(result.target_container_version, MJKSIG_CBOR_VERSION);
        assert_eq!(result.logical_schema_version, 1);
        assert_eq!(MajikSignatureEnvelope::from_mjksig(&result.bytes).unwrap().to_json(), envelope.to_json());
    }

    #[test]
    fn rewrites_legacy_json_mjksmap_without_changing_logical_schema() {
        let map = MajikSignatureMap::empty();
        let json = serde_json::to_vec(&map.to_json()).unwrap();
        let input = wrap(&crate::core::constants::MJKSMAP_MAGIC, MJKSMAP_JSON_VERSION, &json);
        let result = reencode_mjksmap_to_cbor(&input).unwrap();
        assert_eq!(result.source_container_version, MJKSMAP_JSON_VERSION);
        assert_eq!(result.target_container_version, MJKSMAP_CBOR_VERSION);
        assert_eq!(result.logical_schema_version, 1);
        assert_eq!(MajikSignatureMap::from_mjksmap(&result.bytes).unwrap().to_json(), map.to_json());
    }
}
