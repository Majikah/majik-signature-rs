//! Bounded structural inspection for Majik Signature artifacts.
//!
//! This is the Rust counterpart of `utils/inspection.ts`. Byte-slice inputs
//! replace the TypeScript Blob/Uint8Array/ArrayBuffer union. Default inspection
//! reads only the fixed-size container header; optional validation delegates
//! to the existing versioned readers. Neither mode establishes signer trust.

use crate::core::constants::{
    MAX_ENVELOPE_BYTES, MAX_MJKSMAP_BYTES, MJKSIG_CBOR_VERSION, MJKSIG_HEADER_LEN,
    MJKSIG_JSON_VERSION, MJKSIG_MAGIC, MJKSIG_MAGIC_LEN, MJKSIG_SUPPORTED_VERSIONS,
    MJKSMAP_CBOR_VERSION, MJKSMAP_HEADER_LEN, MJKSMAP_JSON_VERSION, MJKSMAP_MAGIC,
    MJKSMAP_MAGIC_LEN, MJKSMAP_SUPPORTED_VERSIONS,
};
use crate::protocol::v1::envelope::MajikSignatureEnvelope;
use crate::protocol::v1::mjksmap::MajikSignatureMap;

/// Detected artifact category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MajikArtifactKind {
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

/// Structural inspection result. It deliberately says nothing about signer or TSA trust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikArtifactInspection {
    pub kind: MajikArtifactKind,
    pub encoding: MajikArtifactEncoding,
    pub container_version: Option<u8>,
    pub schema_version: Option<u8>,
    pub supported: bool,
    pub validation: MajikArtifactValidation,
    pub size: usize,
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
    let payload_len = u32::from_be_bytes([
        length_bytes[0],
        length_bytes[1],
        length_bytes[2],
        length_bytes[3],
    ]) as usize;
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
        MajikArtifactKind::Mjksig => MajikSignatureEnvelope::from_mjksig(input).map(|_| ()),
        MajikArtifactKind::Mjksmap => MajikSignatureMap::from_mjksmap(input).map(|_| ()),
        MajikArtifactKind::Unknown => unreachable!("unknown artifacts returned above"),
    };

    match validation {
        Ok(()) => {
            result.schema_version = Some(1);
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(sig_result.schema_version, Some(1));

        let map_result = inspect_majik_artifact(&map, true);
        assert_eq!(map_result.validation, MajikArtifactValidation::Valid);
        assert_eq!(map_result.schema_version, Some(1));
    }

    #[test]
    fn rejects_reserved_byte_and_payload_length_mismatches() {
        let valid = MajikSignatureEnvelope::empty().to_mjksig_bytes().unwrap();

        let mut reserved = valid.clone();
        reserved[MJKSIG_MAGIC_LEN + 1] = 1;
        assert_eq!(
            inspect_majik_artifact(&reserved, false).validation,
            MajikArtifactValidation::Invalid
        );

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
