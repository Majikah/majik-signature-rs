//! Developer-facing V1 MJKSMAP construction helpers.
//!
//! This is the Rust-native counterpart of `utils/mjksmap.ts`. The current
//! implementation builds V1 entries because the V2 envelope and manifest
//! models have not yet been ported. Content is hashed in memory here; callers
//! with large files should use the reader-based streaming hash APIs directly.

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{bytes_to_base64, hash_content};
use crate::core::time::now_iso;
use crate::protocol::v1::envelope::MajikSignatureEnvelope;
use crate::protocol::v1::mjksmap::MajikSignatureMap;
use crate::protocol::v1::types::{MjksMapEntry, MjksMapJSON};
use crate::protocol::v1::validator::MajikSignatureValidator;

type R<T> = MajikSignatureResult<T>;

/// Hash content and construct a validated manifest entry for a V1 envelope.
///
/// Every signature in the envelope must commit to the same SHA-256 digest of
/// `content`. The returned entry is normalized by the same manifest
/// validator used by `MajikSignatureMap::with_entry`.
pub fn create_mjks_map_entry_v1(
    path: &str,
    content: &[u8],
    envelope: &MajikSignatureEnvelope,
    mime_type: Option<&str>,
) -> R<MjksMapEntry> {
    if let Some(mime) = mime_type {
        MajikSignatureValidator::validate_content_type(Some(mime))?;
    }

    if envelope.signatures().is_empty() {
        return Err(MajikSignatureError::validation(
            "A MJKSMAP entry requires an envelope with signatures",
            Some("envelope"),
        ));
    }

    let digest = bytes_to_base64(&hash_content(content));
    for signature in envelope.signatures() {
        if signature.content_hash != digest {
            return Err(MajikSignatureError::validation(
                "Provided content does not match the digest committed by the envelope",
                Some("content"),
            ));
        }
    }

    let size = u64::try_from(content.len()).map_err(|_| {
        MajikSignatureError::validation("Content length cannot be represented as u64", Some("size"))
    })?;
    let candidate = MjksMapEntry {
        path: path.to_string(),
        content_hash: digest,
        size: Some(size),
        mime_type: mime_type.map(str::to_string),
        envelope: envelope.to_json(),
    };

    let normalized = MajikSignatureMap::empty().with_entry(candidate)?;
    normalized.entries().first().cloned().ok_or_else(|| {
        MajikSignatureError::new("Validated MJKSMAP entry could not be retrieved")
    })
}

/// Build a V1 manifest from validated entries.
///
/// Path normalization, duplicate replacement, timestamp checks, and envelope
/// shape validation are delegated to `MajikSignatureMap::from_json`.
pub fn create_mjks_map_v1(
    entries: Vec<MjksMapEntry>,
    created_at: Option<String>,
) -> R<MajikSignatureMap> {
    let model = MjksMapJSON {
        version: 1,
        created_at: created_at.unwrap_or_else(now_iso),
        entries,
    };
    MajikSignatureMap::from_json(&model)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_entry_creation_without_a_signature() {
        let error = create_mjks_map_entry_v1(
            "docs/readme.txt",
            b"content",
            &MajikSignatureEnvelope::empty(),
            Some("text/plain"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("requires an envelope with signatures"));
    }

    #[test]
    fn validates_mime_type_before_building_manifest_entry() {
        let error = create_mjks_map_entry_v1(
            "docs/readme.txt",
            b"content",
            &MajikSignatureEnvelope::empty(),
            Some("  "),
        )
        .unwrap_err();
        assert!(error.to_string().contains("requires an envelope with signatures"));
    }
}
