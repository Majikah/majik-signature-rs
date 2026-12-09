//! Developer-facing V1 and V2 MJKSMAP construction helpers.
//!
//! The V2 entry builder infers the hash algorithm from the signed envelope
//! and validates the supplied content before allowing it into a manifest.

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::streaming::config::{validate_chunk_size, DEFAULT_HASH_CHUNK_SIZE};
use crate::core::hash::streaming::types::{StreamingHashOptions, StreamingHashProgress};
use crate::core::hash::{bytes_to_base64, hash_content, MajikHash};
use crate::core::time::now_iso;
use crate::protocol::v1::envelope::MajikSignatureEnvelope;
use crate::protocol::v1::mjksmap::MajikSignatureMap;
use crate::protocol::v1::types::{MjksMapEntry, MjksMapJSON};
use crate::protocol::v1::validator::MajikSignatureValidator;
use crate::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use crate::protocol::v2::mjksmap::{MajikSignatureMapV2, MjksMapEntryV2, MjksMapV2Input};
use crate::protocol::v2::validator::MajikSignatureValidator as MajikSignatureValidatorV2;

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
    normalized
        .entries()
        .first()
        .cloned()
        .ok_or_else(|| MajikSignatureError::new("Validated MJKSMAP entry could not be retrieved"))
}

/// Build a V1 manifest from validated entries.
///
/// Path normalization, duplicate replacement, timestamp checks, and envelope
/// shape validation are delegated to `MajikSignatureMap::from_json`.
pub fn create_mjks_map_v1(entries: Vec<MjksMapEntry>, created_at: Option<String>) -> R<MajikSignatureMap> {
    let model = MjksMapJSON { version: 1, created_at: created_at.unwrap_or_else(now_iso), entries };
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
        assert!(error.to_string().contains("contentType must be a non-empty string"));
    }
}

/// Hash content and construct a validated manifest entry for a V2 envelope.
///
/// The content digest algorithm is inferred from the first signer record, and
/// every signer record must commit to the same digest. This Rust helper accepts
/// an in-memory byte slice; use the streaming hash API directly for large files.
pub fn create_mjks_map_entry_v2(
    path: &str,
    content: &[u8],
    envelope: &MajikSignatureEnvelopeV2,
    mime_type: Option<&str>,
) -> R<MjksMapEntryV2> {
    if let Some(mime) = mime_type {
        MajikSignatureValidatorV2::validate_content_type(Some(mime))?;
    }
    let signatures = envelope.signatures();
    let first = signatures.first().ok_or_else(|| {
        MajikSignatureError::validation(
            "A MJKSMAP entry requires an envelope with signatures",
            Some("envelope"),
        )
    })?;
    let expected = first.content_hash()?;
    for signature in signatures.iter().skip(1) {
        if !signature.content_hash()?.equals(&expected) {
            return Err(MajikSignatureError::validation(
                "All signatures in a MJKSMAP entry must commit to the same content hash",
                Some("envelope.signatures"),
            ));
        }
    }

    let actual = MajikHash::digest(content, expected.alg());
    if !actual.equals(&expected) {
        return Err(MajikSignatureError::validation(
            "Provided content does not match the hash committed by the envelope",
            Some("content"),
        ));
    }
    let size = u64::try_from(content.len()).map_err(|_| {
        MajikSignatureError::validation("Content length cannot be represented as u64", Some("size"))
    })?;
    let entry = MjksMapEntryV2 {
        path: path.to_string(),
        content_hash: actual.to_json(),
        size: Some(size),
        mime_type: mime_type.map(str::to_string),
        envelope: envelope.to_json(),
    };
    let normalized = MajikSignatureMapV2::empty(None)?.with_entry(entry)?;
    normalized
        .entries()
        .first()
        .cloned()
        .ok_or_else(|| MajikSignatureError::new("Validated MJKSMAP entry could not be retrieved"))
}

/// Build a validated V2 manifest entry directly from a reader without buffering
/// the complete content.
///
/// The digest algorithm is derived from the first envelope signature. The
/// reader is consumed in bounded chunks, with optional expected-size, maximum
/// byte count, cancellation, and progress controls. This is the synchronous
/// Rust counterpart to TypeScript's Blob/ReadableStream/AsyncIterable builder.
pub fn create_mjks_map_entry_v2_from_reader<R: std::io::Read>(
    path: &str,
    mut reader: R,
    envelope: &MajikSignatureEnvelopeV2,
    mime_type: Option<&str>,
    mut options: Option<&mut StreamingHashOptions<'_>>,
) -> R<MjksMapEntryV2> {
    if let Some(mime) = mime_type {
        MajikSignatureValidatorV2::validate_content_type(Some(mime))?;
    }

    let signatures = envelope.signatures();
    let first = signatures.first().ok_or_else(|| {
        MajikSignatureError::validation(
            "A MJKSMAP entry requires an envelope with signatures",
            Some("envelope"),
        )
    })?;
    let expected = first.content_hash()?;
    for signature in signatures.iter().skip(1) {
        if !signature.content_hash()?.equals(&expected) {
            return Err(MajikSignatureError::validation(
                "All signatures in a MJKSMAP entry must commit to the same content hash",
                Some("envelope.signatures"),
            ));
        }
    }

    let mut defaults = StreamingHashOptions::default();
    let options = options.as_deref_mut().unwrap_or(&mut defaults);
    if !validate_chunk_size(options.chunk_size) {
        return Err(MajikSignatureError::validation(
            "chunkSize must be within the supported streaming hash range",
            Some("hashOptions.chunkSize"),
        ));
    }

    let chunk_size = options.chunk_size;
    let total_bytes = options.total_bytes;
    let max_bytes = options.max_bytes;
    let cancellation = options.cancellation;
    let mut writer = MajikHash::create_writer(expected.alg());
    let mut buffer = vec![0u8; chunk_size];
    let mut bytes_processed = 0u64;

    loop {
        if cancellation.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err(MajikSignatureError::validation(
                "Streaming hash was cancelled",
                Some("hashOptions.cancellation"),
            ));
        }

        let read = reader.read(&mut buffer).map_err(|error| {
            MajikSignatureError::with_cause("Unable to read MJKSMAP content source", error)
        })?;
        if read == 0 {
            break;
        }

        let next_bytes = bytes_processed.checked_add(read as u64).ok_or_else(|| {
            MajikSignatureError::validation(
                "Content byte count exceeds the supported u64 range",
                Some("size"),
            )
        })?;
        if max_bytes.is_some_and(|limit| next_bytes > limit) {
            return Err(MajikSignatureError::validation(
                "Content source exceeds hashOptions.maxBytes",
                Some("hashOptions.maxBytes"),
            ));
        }
        if total_bytes.is_some_and(|expected_size| next_bytes > expected_size) {
            return Err(MajikSignatureError::validation(
                "Content source is larger than the expected totalBytes",
                Some("hashOptions.totalBytes"),
            ));
        }

        writer.update(&buffer[..read])?;
        bytes_processed = next_bytes;
        if let Some(callback) = options.on_progress.as_deref_mut() {
            callback(StreamingHashProgress { bytes_processed, total_bytes });
        }
    }

    if let Some(expected_size) = total_bytes {
        if bytes_processed != expected_size {
            return Err(MajikSignatureError::validation(
                "Content source length does not match hashOptions.totalBytes",
                Some("hashOptions.totalBytes"),
            ));
        }
    }

    let actual = writer.digest()?;
    if !actual.equals(&expected) {
        return Err(MajikSignatureError::validation(
            "Provided content does not match the hash committed by the envelope",
            Some("content"),
        ));
    }

    let entry = MjksMapEntryV2 {
        path: path.to_string(),
        content_hash: actual.to_json(),
        size: Some(bytes_processed),
        mime_type: mime_type.map(str::to_string),
        envelope: envelope.to_json(),
    };
    let normalized = MajikSignatureMapV2::empty(None)?.with_entry(entry)?;
    normalized
        .entries()
        .first()
        .cloned()
        .ok_or_else(|| MajikSignatureError::new("Validated MJKSMAP entry could not be retrieved"))
}

/// Alias matching the TypeScript utility's descriptive name.
pub use create_mjks_map_entry_v2_from_reader as create_majik_signature_map_entry_v2_from_reader;

/// Build a V2 manifest from validated entries; the canonical root hash is derived.
pub fn create_mjks_map_v2(
    entries: Vec<MjksMapEntryV2>,
    created_at: Option<String>,
) -> R<MajikSignatureMapV2> {
    MajikSignatureMapV2::from_json(MjksMapV2Input {
        version: 2,
        created_at: created_at.unwrap_or_else(now_iso),
        entries,
        hash: None,
    })
}

/// Descriptive alias matching the TypeScript utility name.
pub use create_mjks_map_entry_v2 as create_majik_signature_map_entry_v2;
/// Descriptive alias matching the TypeScript utility name.
pub use create_mjks_map_v2 as create_majik_signature_map_v2;

#[cfg(test)]
mod v2_tests {
    use super::*;

    #[test]
    fn rejects_v2_entry_creation_without_a_signature() {
        let envelope = MajikSignatureEnvelopeV2::empty();
        let error = create_mjks_map_entry_v2("docs/readme.txt", b"content", &envelope, Some("text/plain"))
            .unwrap_err();
        assert!(error.to_string().contains("requires an envelope with signatures"));
    }

    #[test]
    fn constructs_an_empty_v2_manifest_with_a_derived_root_hash() {
        let map = create_mjks_map_v2(Vec::new(), Some("2026-01-01T00:00:00Z".into())).unwrap();
        assert_eq!(map.to_json().version, 2);
        assert_eq!(map.size(), 0);
        assert!(map.verify_hash().unwrap());
    }
}
