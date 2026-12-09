//! Safe container-encoding migration helpers.
//!
//! Logical migrations preserve the original signed payload version and never
//! re-sign content. Container-only re-encoding remains available separately.

use crate::core::constants::{MJKSIG_CBOR_VERSION, MJKSMAP_CBOR_VERSION, MJKSMAP_MAGIC_LEN};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::protocol::v1::envelope::MajikSignatureEnvelope;
use crate::protocol::v1::mjksmap::MajikSignatureMap;
use crate::protocol::v1::types::{MajikSignatureJSON, MjksMapJSON, MultiSigEnvelope};
use crate::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use crate::protocol::v2::mjksmap::MajikSignatureMapV2;
use crate::protocol::v2::signature::MajikSignatureRecordV2;
use crate::protocol::v2::types::MajikSignatureV2JSON;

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
