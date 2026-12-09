//! Schema-V2 MJKSMAP logical manifest and integrity helpers.
//!
//! This mirrors the TypeScript `protocol/v2/mjksmap.ts` JSON/runtime layer:
//! algorithm-tagged content hashes, normalized paths, unique path indexing,
//! immutable entry replacement, file-hash resolution, and a canonical SHA3-512
//! root commitment.
//!
//! The binary MJKSMAP v2 CBOR container conversion and V1 logical-schema
//! migration remain separate work. This module does not label a JSON manifest
//! as a valid CBOR container.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::core::constants::{MAX_MJKSMAP_ENTRIES, MAX_MJKSMAP_JSON_BYTES, MAX_MJKSMAP_PATH_CHARS};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{HashAlgorithmId, MajikHash, MajikHashJSON};
use crate::core::time::now_iso;
use crate::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use crate::protocol::v2::types::MultiSigEnvelopeV2JSON;

type R<T> = MajikSignatureResult<T>;

/// One schema-V2 MJKSMAP entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MjksMapEntryV2 {
    /// Normalized relative POSIX-style path.
    pub path: String,
    /// Algorithm-tagged content digest.
    pub content_hash: MajikHashJSON,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// V2 logical multi-signature envelope.
    pub envelope: MultiSigEnvelopeV2JSON,
}

/// Canonical payload committed by the schema-V2 MJKSMAP integrity hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MjksMapV2HashPayload {
    pub version: u8,
    pub created_at: String,
    pub entries: Vec<MjksMapEntryV2>,
    pub count: usize,
}

/// JSON representation of a schema-V2 MJKSMAP manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MjksMapV2JSON {
    pub version: u8,
    pub created_at: String,
    pub entries: Vec<MjksMapEntryV2>,
    pub hash: MajikHashJSON,
}

/// Input accepted by the V2 parser; the root hash is optional and otherwise derived.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MjksMapV2Input {
    pub version: u8,
    pub created_at: String,
    pub entries: Vec<MjksMapEntryV2>,
    #[serde(default)]
    pub hash: Option<MajikHashJSON>,
}

/// Result of resolving a path and optionally comparing its supplied content bytes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MjksMapV2FindResult {
    pub found: bool,
    pub entry: Option<MjksMapEntryV2>,
    pub hash_matches: Option<bool>,
}

/// Validated, immutable logical schema-V2 manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikSignatureMapV2 {
    json: MjksMapV2JSON,
}

impl MajikSignatureMapV2 {
    /// Build an empty V2 manifest with a current UTC timestamp by default.
    pub fn empty(created_at: Option<String>) -> R<Self> {
        Self::from_json(MjksMapV2Input {
            version: 2,
            created_at: created_at.unwrap_or_else(now_iso),
            entries: Vec::new(),
            hash: None,
        })
    }

    /// Parse, normalize, validate, and verify a V2 JSON manifest.
    pub fn from_json(input: MjksMapV2Input) -> R<Self> {
        if input.version != 2 {
            return Err(MajikSignatureError::validation(
                "MJKSMAP logical schema version must be 2",
                Some("version"),
            ));
        }
        validate_timestamp(&input.created_at)?;
        if input.entries.len() > MAX_MJKSMAP_ENTRIES {
            return Err(MajikSignatureError::validation(
                "MJKSMAP entry count exceeds the configured limit",
                Some("entries"),
            ));
        }

        let mut entries = Vec::with_capacity(input.entries.len());
        let mut paths = HashSet::with_capacity(input.entries.len());
        for (index, mut entry) in input.entries.into_iter().enumerate() {
            entry.path = validate_and_normalize_path(&entry.path)?;
            if !paths.insert(entry.path.clone()) {
                return Err(MajikSignatureError::validation(
                    format!("Duplicate MJKSMAP path after normalization at entry {index}"),
                    Some("entries"),
                ));
            }

            MajikHash::from_json(&entry.content_hash)?;
            if let Some(mime) = entry.mime_type.as_deref() {
                validate_mime_type(mime)?;
            }

            let envelope = MajikSignatureEnvelopeV2::from_json(entry.envelope.clone())?;
            if envelope.signatures().is_empty() {
                return Err(MajikSignatureError::validation(
                    format!("MJKSMAP entry {index} must contain at least one V2 signature"),
                    Some("entries"),
                ));
            }
            entries.push(entry);
        }

        let expected_hash = compute_manifest_hash(&input.created_at, &entries)?;
        if let Some(supplied) = input.hash.as_ref() {
            let supplied_hash = MajikHash::from_json(supplied)?;
            if !supplied_hash.equals(&expected_hash) {
                return Err(MajikSignatureError::validation(
                    "MJKSMAP V2 root hash does not match the canonical manifest payload",
                    Some("hash"),
                ));
            }
        }

        Ok(Self {
            json: MjksMapV2JSON {
                version: 2,
                created_at: input.created_at,
                entries,
                hash: expected_hash.to_json(),
            },
        })
    }

    /// Parse a JSON string, enforcing the configured UTF-8 byte limit first.
    pub fn from_json_str(input: &str) -> R<Self> {
        if input.len() > MAX_MJKSMAP_JSON_BYTES {
            return Err(MajikSignatureError::serialization(
                "MJKSMAP JSON exceeds the maximum supported size",
            ));
        }
        let parsed: MjksMapV2Input = serde_json::from_str(input).map_err(|error| {
            MajikSignatureError::serialization_with_cause("MJKSMAP V2 payload is not valid JSON", error)
        })?;
        Self::from_json(parsed)
    }

    /// Return a detached JSON representation, including its root hash.
    pub fn to_json(&self) -> MjksMapV2JSON {
        self.json.clone()
    }

    /// Return the ordered entry list.
    pub fn entries(&self) -> &[MjksMapEntryV2] {
        &self.json.entries
    }

    /// Return the algorithm-tagged root commitment.
    pub fn hash(&self) -> &MajikHashJSON {
        &self.json.hash
    }

    /// Return the number of entries.
    pub fn size(&self) -> usize {
        self.json.entries.len()
    }

    /// Recompute the manifest commitment and compare it with the stored root.
    pub fn verify_hash(&self) -> R<bool> {
        let expected = compute_manifest_hash(&self.json.created_at, &self.json.entries)?;
        let actual = MajikHash::from_json(&self.json.hash)?;
        Ok(expected.equals(&actual))
    }

    /// Immutably insert or replace an entry by its normalized path.
    pub fn with_entry(&self, mut entry: MjksMapEntryV2) -> R<Self> {
        entry.path = validate_and_normalize_path(&entry.path)?;
        let mut entries = self.json.entries.clone();
        if let Some(index) = entries.iter().position(|existing| existing.path == entry.path) {
            entries[index] = entry;
        } else {
            if entries.len() >= MAX_MJKSMAP_ENTRIES {
                return Err(MajikSignatureError::validation(
                    "MJKSMAP entry count exceeds the configured limit",
                    Some("entries"),
                ));
            }
            entries.push(entry);
        }
        Self::from_json(MjksMapV2Input {
            version: 2,
            created_at: self.json.created_at.clone(),
            entries,
            hash: None,
        })
    }

    /// Immutably remove an entry by its normalized path.
    pub fn without_path(&self, path: &str) -> R<Self> {
        let normalized = validate_and_normalize_path(path)?;
        let entries = self.json.entries.iter().filter(|entry| entry.path != normalized).cloned().collect();
        Self::from_json(MjksMapV2Input {
            version: 2,
            created_at: self.json.created_at.clone(),
            entries,
            hash: None,
        })
    }

    /// Find an entry by normalized path.
    pub fn get_by_path(&self, path: &str) -> R<Option<&MjksMapEntryV2>> {
        let normalized = validate_and_normalize_path(path)?;
        Ok(self.json.entries.iter().find(|entry| entry.path == normalized))
    }

    /// Find all entries whose algorithm-tagged content hash matches.
    pub fn find_by_hash(&self, hash: &MajikHashJSON) -> R<Vec<&MjksMapEntryV2>> {
        let wanted = MajikHash::from_json(hash)?;
        let matches = self
            .json
            .entries
            .iter()
            .filter_map(|entry| {
                let current = MajikHash::from_json(&entry.content_hash).ok()?;
                current.equals(&wanted).then_some(entry)
            })
            .collect();
        Ok(matches)
    }

    /// Resolve a path against content bytes and report whether the digest matches.
    pub fn resolve(&self, path: &str, content: &[u8]) -> R<MjksMapV2FindResult> {
        let Some(entry) = self.get_by_path(path)? else {
            return Ok(MjksMapV2FindResult::default());
        };
        let expected = MajikHash::from_json(&entry.content_hash)?;
        let actual = MajikHash::digest(content, expected.alg());
        Ok(MjksMapV2FindResult {
            found: true,
            entry: Some(entry.clone()),
            hash_matches: Some(expected.equals(&actual)),
        })
    }
}

fn validate_timestamp(value: &str) -> R<()> {
    if value.parse::<jiff::Timestamp>().is_err() {
        return Err(MajikSignatureError::validation(
            "MJKSMAP createdAt must be a valid UTC timestamp",
            Some("createdAt"),
        ));
    }
    Ok(())
}

fn validate_mime_type(value: &str) -> R<()> {
    if value.is_empty() || value.trim() != value || value.len() > 255 || value.chars().any(char::is_control) {
        return Err(MajikSignatureError::validation(
            "MJKSMAP mimeType must be a valid non-empty string",
            Some("mimeType"),
        ));
    }
    Ok(())
}

fn validate_and_normalize_path(input: &str) -> R<String> {
    if input.encode_utf16().count() > MAX_MJKSMAP_PATH_CHARS {
        return Err(MajikSignatureError::validation(
            "MJKSMAP path exceeds the configured character limit",
            Some("path"),
        ));
    }
    if input.chars().any(|ch| {
        ch.is_control()
            || matches!(
                ch,
                '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
    }) {
        return Err(MajikSignatureError::validation(
            "MJKSMAP path contains control or bidirectional formatting characters",
            Some("path"),
        ));
    }

    let normalized = input.trim().replace('\\', "/");
    let without_drive = if normalized.as_bytes().get(1) == Some(&b':') {
        normalized.get(2..).unwrap_or_default()
    } else {
        normalized.as_str()
    };
    let relative = without_drive.trim_start_matches('/');
    let segments: Vec<&str> = relative.split('/').collect();
    if relative.is_empty()
        || segments.iter().any(|segment| segment.is_empty() || *segment == "." || *segment == "..")
    {
        return Err(MajikSignatureError::validation(
            "MJKSMAP path must be a normalized relative path without traversal segments",
            Some("path"),
        ));
    }
    Ok(relative.to_string())
}

fn compute_manifest_hash(created_at: &str, entries: &[MjksMapEntryV2]) -> R<MajikHash> {
    let payload = MjksMapV2HashPayload {
        version: 2,
        created_at: created_at.to_string(),
        entries: entries.to_vec(),
        count: entries.len(),
    };
    let value = serde_json::to_value(payload).map_err(|error| {
        MajikSignatureError::serialization_with_cause(
            "Failed to serialize canonical MJKSMAP V2 hash payload",
            error,
        )
    })?;
    let canonical = sort_json_object_keys(value);
    let bytes = serde_json::to_vec(&canonical).map_err(|error| {
        MajikSignatureError::serialization_with_cause(
            "Failed to encode canonical MJKSMAP V2 hash payload",
            error,
        )
    })?;
    Ok(MajikHash::digest(&bytes, HashAlgorithmId::Sha3_512))
}

fn sort_json_object_keys(value: Value) -> Value {
    match value {
        Value::Array(values) => Value::Array(values.into_iter().map(sort_json_object_keys).collect()),
        Value::Object(object) => {
            let mut entries: Vec<(String, Value)> = object.into_iter().collect();
            entries.sort_by(|left, right| left.0.cmp(&right.0));
            let mut sorted = serde_json::Map::new();
            for (key, value) in entries {
                sorted.insert(key, sort_json_object_keys(value));
            }
            Value::Object(sorted)
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_windows_paths_and_rejects_traversal() {
        assert_eq!(validate_and_normalize_path(r"C:\docs\report.pdf").unwrap(), "docs/report.pdf");
        assert!(validate_and_normalize_path("docs/../secret.txt").is_err());
        assert!(validate_and_normalize_path("docs//secret.txt").is_err());
        assert!(validate_and_normalize_path("docs/\u{202E}secret.txt").is_err());
    }

    #[test]
    fn empty_manifest_has_stable_algorithm_tagged_hash() {
        let map = MajikSignatureMapV2::empty(Some("2026-12-09T00:00:00Z".into())).unwrap();
        assert_eq!(map.size(), 0);
        assert_eq!(map.hash().alg, "hash:sha3-512");
        assert!(map.verify_hash().unwrap());
    }

    #[test]
    fn rejects_invalid_version_and_noncanonical_hash() {
        let mut input = MjksMapV2Input {
            version: 1,
            created_at: "2026-12-09T00:00:00Z".into(),
            entries: Vec::new(),
            hash: None,
        };
        assert!(MajikSignatureMapV2::from_json(input.clone()).is_err());
        input.version = 2;
        input.hash = Some(MajikHash::digest(b"wrong", HashAlgorithmId::Sha3_512).to_json());
        assert!(MajikSignatureMapV2::from_json(input).is_err());
    }
}
