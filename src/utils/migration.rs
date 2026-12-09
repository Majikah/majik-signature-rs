//! Safe container-encoding migration helpers.
//!
//! The TypeScript utility migrates V1 logical schemas into V2 logical models.
//! This Rust port does not yet implement V2 envelope/MJKSMAP schemas, so these
//! functions intentionally perform only the compatible container-layer
//! upgrade: parse an existing V1 logical model and rewrite it using the current
//! CBOR container encoding. Signature payload bytes and logical schema version
//! remain unchanged; no signature is re-created or re-signed.

use crate::core::constants::{
    MJKSIG_CBOR_VERSION, MJKSIG_MAGIC_LEN, MJKSMAP_CBOR_VERSION, MJKSMAP_MAGIC_LEN,
};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::protocol::v1::envelope::MajikSignatureEnvelope;
use crate::protocol::v1::mjksmap::MajikSignatureMap;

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
    fn rewrites_legacy_json_mjksig_without_changing_logical_schema() {
        let envelope = MajikSignatureEnvelope::empty();
        let json = envelope.to_json_string();
        let input = wrap(
            &crate::core::constants::MJKSIG_MAGIC,
            MJKSIG_JSON_VERSION,
            json.as_bytes(),
        );
        let result = reencode_mjksig_to_cbor(&input).unwrap();
        assert_eq!(result.source_container_version, MJKSIG_JSON_VERSION);
        assert_eq!(result.target_container_version, MJKSIG_CBOR_VERSION);
        assert_eq!(result.logical_schema_version, 1);
        assert_eq!(
            MajikSignatureEnvelope::from_mjksig(&result.bytes).unwrap().to_json(),
            envelope.to_json()
        );
    }

    #[test]
    fn rewrites_legacy_json_mjksmap_without_changing_logical_schema() {
        let map = MajikSignatureMap::empty();
        let json = serde_json::to_vec(&map.to_json()).unwrap();
        let input = wrap(
            &crate::core::constants::MJKSMAP_MAGIC,
            MJKSMAP_JSON_VERSION,
            &json,
        );
        let result = reencode_mjksmap_to_cbor(&input).unwrap();
        assert_eq!(result.source_container_version, MJKSMAP_JSON_VERSION);
        assert_eq!(result.target_container_version, MJKSMAP_CBOR_VERSION);
        assert_eq!(result.logical_schema_version, 1);
        assert_eq!(
            MajikSignatureMap::from_mjksmap(&result.bytes).unwrap().to_json(),
            map.to_json()
        );
    }
}
