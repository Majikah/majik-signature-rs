//! Schema-V2 MJKSMAP logical manifest and integrity helpers.
//!
//! This mirrors the TypeScript `protocol/v2/mjksmap.ts` JSON/runtime layer:
//! algorithm-tagged content hashes, normalized paths, unique path indexing,
//! immutable entry replacement, file-hash resolution, and a canonical SHA3-512
//! root commitment.
//!
//! The logical JSON schema, framed CBOR container, and V1-to-V2 logical
//! migration are separate layers. Writers emit the current CBOR container;
//! readers accept supported legacy JSON/CBOR and current CBOR encodings.
//! Container version and logical schema version are validated independently.

use std::collections::HashSet;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ciborium::value::Value as CborValue;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::core::cbor::{decode_cbor, encode_cbor, envelope_from_cbor};
use crate::core::constants::{
    MAX_MJKSMAP_BYTES, MAX_MJKSMAP_ENTRIES, MAX_MJKSMAP_JSON_BYTES, MAX_MJKSMAP_PATH_CHARS,
    MJKSMAP_HEADER_LEN, MJKSMAP_JSON_VERSION, MJKSMAP_MAGIC, MJKSMAP_MAGIC_LEN, MJKSMAP_SUPPORTED_VERSIONS,
    MJKSMAP_VERSION,
};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{HashAlgorithmId, MajikHash, MajikHashJSON};
use crate::core::time::now_iso;
use crate::protocol::v1::envelope::MajikSignatureEnvelope;
use crate::protocol::v1::mjksmap::MajikSignatureMap;
use crate::protocol::v1::types::MjksMapJSON;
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
    /// Optional file size in bytes for this manifest entry.
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional MIME type of the referenced file.
    pub mime_type: Option<String>,
    /// V2 logical multi-signature envelope.
    pub envelope: MultiSigEnvelopeV2JSON,
}

/// Canonical payload committed by the schema-V2 MJKSMAP integrity hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MjksMapV2HashPayload {
    /// Logical MJKSMAP version committed to by this canonical hash payload.
    pub version: u8,
    /// Manifest creation timestamp included in the integrity commitment.
    pub created_at: String,
    /// Canonical ordered entry list included in the manifest hash.
    pub entries: Vec<MjksMapEntryV2>,
    /// Number of entries included in this payload.
    pub count: usize,
}

/// JSON representation of a schema-V2 MJKSMAP manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MjksMapV2JSON {
    /// Logical MJKSMAP manifest version.
    pub version: u8,
    /// Timestamp at which the manifest was generated.
    pub created_at: String,
    /// File entries indexed by normalized relative path.
    pub entries: Vec<MjksMapEntryV2>,
    /// Algorithm-tagged digest committing to the canonical manifest payload.
    pub hash: MajikHashJSON,
}

/// Input accepted by the V2 parser; the root hash is optional and otherwise derived.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MjksMapV2Input {
    /// Logical MJKSMAP version supplied for validation.
    pub version: u8,
    /// Manifest creation timestamp supplied by the caller.
    pub created_at: String,
    /// File entries to include in the generated or validated manifest.
    pub entries: Vec<MjksMapEntryV2>,
    #[serde(default)]
    /// Optional precomputed integrity digest; when omitted, the implementation can compute it.
    pub hash: Option<MajikHashJSON>,
}

/// Result of resolving a path and optionally comparing its supplied content bytes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MjksMapV2FindResult {
    /// Whether a matching entry was found by the requested lookup.
    pub found: bool,
    /// Matched manifest entry, when present.
    pub entry: Option<MjksMapEntryV2>,
    /// Whether the supplied content hash matches the matched entry, when comparison was requested.
    pub hash_matches: Option<bool>,
}

/// Outcome when resolving a file by its preferred path and then its content digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MjksMapV2ResolveStatus {
    PathMatch,
    PathTampered,
    Relocated,
    NotFound,
}

/// Result of V2 MJKSMAP path-first and content-hash resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MjksMapV2ResolveResult {
    pub status: MjksMapV2ResolveStatus,
    pub entry: Option<MjksMapEntryV2>,
    pub original_path: Option<String>,
}

/// V2 envelope resolved from a MJKSMAP entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MjksMapV2EnvelopeEntry {
    pub path: String,
    pub envelope: MajikSignatureEnvelopeV2,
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

    /// Return the logical MJKSMAP schema version.
    pub fn version(&self) -> u8 {
        self.json.version
    }

    /// Return the manifest creation timestamp.
    pub fn created_at(&self) -> &str {
        &self.json.created_at
    }

    /// Return the ordered entry list.
    pub fn entries(&self) -> &[MjksMapEntryV2] {
        &self.json.entries
    }

    /// Return the algorithm-tagged root commitment.
    pub fn hash(&self) -> &MajikHashJSON {
        &self.json.hash
    }

    /// Return the root commitment as a validated immutable hash value.
    pub fn hash_value(&self) -> R<MajikHash> {
        MajikHash::from_json(&self.json.hash)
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

    /// V1-compatible alias for lookup by normalized path.
    pub fn get_entry(&self, path: &str) -> R<Option<&MjksMapEntryV2>> {
        self.get_by_path(path)
    }

    /// Whether a normalized path is represented in this manifest.
    pub fn has_entry(&self, path: &str) -> R<bool> {
        Ok(self.get_by_path(path)?.is_some())
    }

    /// V1-compatible immutable removal alias.
    pub fn without_entry(&self, path: &str) -> R<Self> {
        self.without_path(path)
    }

    /// Resolve the rich V2 envelope model associated with one path.
    pub fn get_envelope(&self, path: &str) -> R<Option<MajikSignatureEnvelopeV2>> {
        self.get_by_path(path)?
            .map(|entry| MajikSignatureEnvelopeV2::from_json(entry.envelope.clone()))
            .transpose()
    }

    /// Resolve each manifest entry to its rich V2 envelope model.
    pub fn get_all_envelopes(&self) -> R<Vec<MjksMapV2EnvelopeEntry>> {
        self.json
            .entries
            .iter()
            .map(|entry| {
                Ok(MjksMapV2EnvelopeEntry {
                    path: entry.path.clone(),
                    envelope: MajikSignatureEnvelopeV2::from_json(entry.envelope.clone())?,
                })
            })
            .collect()
    }

    /// Find one entry by its exact path and verify supplied bytes using its digest algorithm.
    pub fn find_entry(&self, path: &str, content: &[u8]) -> R<MjksMapV2FindResult> {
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

    /// Find all entries whose algorithm-tagged content digest matches these bytes.
    pub fn find_entries_by_hash(&self, content: &[u8]) -> R<Vec<MjksMapEntryV2>> {
        let mut matches = Vec::new();
        for entry in &self.json.entries {
            let expected = MajikHash::from_json(&entry.content_hash)?;
            let actual = MajikHash::digest(content, expected.alg());
            if expected.equals(&actual) {
                matches.push(entry.clone());
            }
        }
        Ok(matches)
    }

    /// Resolve by exact path first, then locate the same bytes after a rename or move.
    pub fn resolve_entry(&self, path: &str, content: &[u8]) -> R<MjksMapV2ResolveResult> {
        let direct = self.find_entry(path, content)?;
        if let Some(entry) = direct.entry {
            return Ok(MjksMapV2ResolveResult {
                status: if direct.hash_matches == Some(true) {
                    MjksMapV2ResolveStatus::PathMatch
                } else {
                    MjksMapV2ResolveStatus::PathTampered
                },
                entry: Some(entry),
                original_path: None,
            });
        }
        let matches = self.find_entries_by_hash(content)?;
        if let Some(entry) = matches.into_iter().next() {
            return Ok(MjksMapV2ResolveResult {
                status: MjksMapV2ResolveStatus::Relocated,
                original_path: Some(entry.path.clone()),
                entry: Some(entry),
            });
        }
        Ok(MjksMapV2ResolveResult {
            status: MjksMapV2ResolveStatus::NotFound,
            entry: None,
            original_path: None,
        })
    }

    /// Revalidate every entry and the canonical root hash.
    pub fn validate(&self) -> R<()> {
        Self::from_json(MjksMapV2Input {
            version: self.json.version,
            created_at: self.json.created_at.clone(),
            entries: self.json.entries.clone(),
            hash: Some(self.json.hash.clone()),
        })
        .map(|_| ())
    }

    /// Return whether this in-memory manifest passes structural and root-hash validation.
    pub fn is_valid(&self) -> bool {
        self.validate().is_ok()
    }

    /// Return whether bytes contain a well-formed supported MJKSMAP container.
    pub fn is_mjksmap(input: &[u8]) -> bool {
        input.len() >= MJKSMAP_MAGIC_LEN && input[..MJKSMAP_MAGIC_LEN] == MJKSMAP_MAGIC
    }

    /// Migrate a validated logical V1 manifest into V2 without re-signing files.
    pub fn from_legacy_json(input: &MjksMapJSON) -> R<Self> {
        let legacy = MajikSignatureMap::from_json(input)?.to_json();
        let entries = legacy
            .entries
            .iter()
            .map(|entry| {
                let envelope = MajikSignatureEnvelope::from_json(&entry.envelope)?;
                let migrated = MajikSignatureEnvelopeV2::from_legacy_json(&envelope.to_json())?;
                Ok(MjksMapEntryV2 {
                    path: entry.path.clone(),
                    content_hash: MajikHash::from_legacy_base64(
                        &entry.content_hash,
                        HashAlgorithmId::Sha256,
                    )?
                    .to_json(),
                    size: entry.size,
                    mime_type: entry.mime_type.clone(),
                    envelope: migrated.to_json(),
                })
            })
            .collect::<R<Vec<_>>>()?;
        Self::from_json(MjksMapV2Input { version: 2, created_at: legacy.created_at, entries, hash: None })
    }

    /// Serialize this V2 manifest into the standard CBOR MJKSMAP container.
    pub fn to_mjksmap_bytes(&self) -> R<Vec<u8>> {
        let entries = self
            .json
            .entries
            .iter()
            .map(|entry| {
                let envelope = MajikSignatureEnvelopeV2::from_json(entry.envelope.clone())?;
                let mut fields = vec![
                    ("path", CborValue::Text(entry.path.clone())),
                    ("contentHash", cbor_hash_to_value(&entry.content_hash)?),
                ];
                if let Some(size) = entry.size {
                    fields.push(("size", CborValue::Integer(size.into())));
                }
                if let Some(mime_type) = entry.mime_type.as_deref() {
                    fields.push(("mimeType", CborValue::Text(mime_type.to_string())));
                }
                let envelope_value = decode_cbor(&envelope.to_cbor()?).map_err(|error| {
                    MajikSignatureError::serialization_with_cause(
                        "Unable to decode V2 envelope CBOR for MJKSMAP",
                        error,
                    )
                })?;
                fields.push(("envelope", envelope_value));
                Ok(cbor_map(fields))
            })
            .collect::<R<Vec<_>>>()?;

        let payload_value = cbor_map(vec![
            ("version", CborValue::Integer(2.into())),
            ("createdAt", CborValue::Text(self.json.created_at.clone())),
            ("entries", CborValue::Array(entries)),
            ("hash", cbor_hash_to_value(&self.json.hash)?),
        ]);
        let payload = encode_cbor(&payload_value).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Unable to encode MJKSMAP V2 CBOR", error)
        })?;
        if payload.is_empty() || payload.len() > MAX_MJKSMAP_BYTES {
            return Err(MajikSignatureError::serialization(
                "MJKSMAP V2 CBOR payload is empty or exceeds the configured size limit",
            ));
        }
        let payload_length = u32::try_from(payload.len()).map_err(|_| {
            MajikSignatureError::serialization("MJKSMAP payload exceeds the 32-bit container length")
        })?;
        let mut output = Vec::with_capacity(MJKSMAP_HEADER_LEN + payload.len());
        output.extend_from_slice(&MJKSMAP_MAGIC);
        output.push(MJKSMAP_VERSION);
        output.push(0);
        output.extend_from_slice(&payload_length.to_be_bytes());
        output.extend_from_slice(&payload);
        Ok(output)
    }

    /// Alias for to_mjksmap_bytes(); Rust returns the raw container bytes.
    pub fn to_mjksmap(&self) -> R<Vec<u8>> {
        self.to_mjksmap_bytes()
    }

    /// Parse a legacy JSON V1 or current CBOR V2 MJKSMAP container.
    pub fn from_mjksmap(raw: &[u8]) -> R<Self> {
        if raw.len() > MAX_MJKSMAP_BYTES + MJKSMAP_HEADER_LEN {
            return Err(MajikSignatureError::serialization(
                "MJKSMAP input exceeds the configured size limit",
            ));
        }
        if raw.len() < MJKSMAP_HEADER_LEN + 1 || raw[..MJKSMAP_MAGIC_LEN] != MJKSMAP_MAGIC {
            return Err(MajikSignatureError::serialization("Malformed MJKSMAP header"));
        }
        let container_version = raw[MJKSMAP_MAGIC_LEN];
        if !MJKSMAP_SUPPORTED_VERSIONS.contains(&container_version) {
            return Err(MajikSignatureError::serialization(format!(
                "Unsupported MJKSMAP container version: {container_version}"
            )));
        }
        if raw[MJKSMAP_MAGIC_LEN + 1] != 0 {
            return Err(MajikSignatureError::serialization(
                "Malformed MJKSMAP: reserved header byte must be zero",
            ));
        }
        let length_offset = MJKSMAP_MAGIC_LEN + 2;
        let payload_length = u32::from_be_bytes([
            raw[length_offset],
            raw[length_offset + 1],
            raw[length_offset + 2],
            raw[length_offset + 3],
        ]) as usize;
        if payload_length == 0 || payload_length > MAX_MJKSMAP_BYTES {
            return Err(MajikSignatureError::serialization("Malformed MJKSMAP: invalid payload length"));
        }
        let end = MJKSMAP_HEADER_LEN.checked_add(payload_length).ok_or_else(|| {
            MajikSignatureError::serialization("Malformed MJKSMAP: payload length overflow")
        })?;
        if end != raw.len() {
            return Err(MajikSignatureError::serialization(if end > raw.len() {
                "Malformed MJKSMAP: declared payload length exceeds input"
            } else {
                "Malformed MJKSMAP: unexpected trailing bytes"
            }));
        }
        let payload = &raw[MJKSMAP_HEADER_LEN..end];

        if container_version == MJKSMAP_JSON_VERSION {
            let legacy: MjksMapJSON = serde_json::from_slice(payload).map_err(|error| {
                MajikSignatureError::serialization_with_cause("MJKSMAP V1 payload is not valid JSON", error)
            })?;
            return Self::from_legacy_json(&legacy);
        }

        let decoded = decode_cbor(payload).map_err(|error| {
            MajikSignatureError::serialization_with_cause("MJKSMAP CBOR payload is malformed", error)
        })?;
        match cbor_u64(cbor_required(&decoded, "version", "MJKSMAP")?, "MJKSMAP.version")? {
            1 => {
                let legacy = legacy_map_from_cbor(&decoded)?;
                Self::from_legacy_json(&legacy)
            }
            2 => {
                cbor_check_keys(&decoded, &["version", "createdAt", "entries", "hash"], "MJKSMAP")?;
                let created_at =
                    cbor_text(cbor_required(&decoded, "createdAt", "MJKSMAP")?, "MJKSMAP.createdAt")?;
                let entry_values =
                    cbor_array(cbor_required(&decoded, "entries", "MJKSMAP")?, "MJKSMAP.entries")?;
                if entry_values.len() > MAX_MJKSMAP_ENTRIES {
                    return Err(MajikSignatureError::validation(
                        "MJKSMAP entry count exceeds the configured limit",
                        Some("entries"),
                    ));
                }
                let entries = entry_values
                    .iter()
                    .enumerate()
                    .map(|(index, value)| {
                        cbor_check_keys(
                            value,
                            &["path", "contentHash", "size", "mimeType", "envelope"],
                            "MJKSMAP entry",
                        )?;
                        let path = cbor_text(cbor_required(value, "path", "entry")?, "entry.path")?;
                        let content_hash = cbor_hash_from_value(
                            cbor_required(value, "contentHash", "entry")?,
                            "entry.contentHash",
                        )?;
                        let size = cbor_get(value, "size", "entry")?
                            .map(|item| cbor_u64(item, "entry.size"))
                            .transpose()?;
                        let mime_type = cbor_get(value, "mimeType", "entry")?
                            .map(|item| cbor_text(item, "entry.mimeType"))
                            .transpose()?;
                        let envelope_value = cbor_required(value, "envelope", "entry")?;
                        let envelope_bytes = encode_cbor(envelope_value).map_err(|error| {
                            MajikSignatureError::serialization_with_cause(
                                format!("MJKSMAP.entries[{index}].envelope is invalid CBOR"),
                                error,
                            )
                        })?;
                        let envelope = MajikSignatureEnvelopeV2::from_cbor(&envelope_bytes)?.to_json();
                        Ok(MjksMapEntryV2 { path, content_hash, size, mime_type, envelope })
                    })
                    .collect::<R<Vec<_>>>()?;
                let hash = cbor_get(&decoded, "hash", "MJKSMAP")?
                    .map(|item| cbor_hash_from_value(item, "MJKSMAP.hash"))
                    .transpose()?;
                Self::from_json(MjksMapV2Input { version: 2, created_at, entries, hash })
            }
            _ => Err(MajikSignatureError::serialization("Unsupported MJKSMAP logical schema version")),
        }
    }
}

fn cbor_map(fields: Vec<(&str, CborValue)>) -> CborValue {
    CborValue::Map(fields.into_iter().map(|(key, value)| (CborValue::Text(key.to_string()), value)).collect())
}

fn cbor_hash_to_value(input: &MajikHashJSON) -> R<CborValue> {
    let hash = MajikHash::from_json(input)?;
    Ok(cbor_map(vec![
        ("alg", CborValue::Text(hash.alg().as_str().to_string())),
        ("hash", CborValue::Bytes(hash.to_bytes())),
    ]))
}

fn cbor_check_keys(value: &CborValue, allowed: &[&str], field: &str) -> R<()> {
    let CborValue::Map(entries) = value else {
        return Err(MajikSignatureError::serialization(format!("{field} must be a CBOR map")));
    };
    for (key, _) in entries {
        let CborValue::Text(key) = key else {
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

fn cbor_get<'a>(value: &'a CborValue, key: &str, field: &str) -> R<Option<&'a CborValue>> {
    let CborValue::Map(entries) = value else {
        return Err(MajikSignatureError::serialization(format!("{field} must be a CBOR map")));
    };
    Ok(entries.iter().find_map(|(candidate, value)| match candidate {
        CborValue::Text(name) if name == key => Some(value),
        _ => None,
    }))
}

fn cbor_required<'a>(value: &'a CborValue, key: &str, field: &str) -> R<&'a CborValue> {
    cbor_get(value, key, field)?
        .ok_or_else(|| MajikSignatureError::serialization(format!("{field}.{key} is required")))
}

fn cbor_text(value: &CborValue, field: &str) -> R<String> {
    match value {
        CborValue::Text(value) => Ok(value.clone()),
        _ => Err(MajikSignatureError::serialization(format!("{field} must be CBOR text"))),
    }
}

fn cbor_u64(value: &CborValue, field: &str) -> R<u64> {
    match value {
        CborValue::Integer(value) => u64::try_from(i128::from(*value))
            .map_err(|_| MajikSignatureError::serialization(format!("{field} must be an unsigned integer"))),
        _ => Err(MajikSignatureError::serialization(format!("{field} must be an unsigned integer"))),
    }
}

fn cbor_array<'a>(value: &'a CborValue, field: &str) -> R<&'a [CborValue]> {
    match value {
        CborValue::Array(values) => Ok(values),
        _ => Err(MajikSignatureError::serialization(format!("{field} must be an array"))),
    }
}

fn cbor_bytes_base64(value: &CborValue, field: &str) -> R<String> {
    let bytes = match value {
        CborValue::Bytes(bytes) => bytes,
        CborValue::Tag(64, inner) => match inner.as_ref() {
            CborValue::Bytes(bytes) => bytes,
            _ => {
                return Err(MajikSignatureError::serialization(format!("{field} must be a CBOR byte string")))
            }
        },
        _ => return Err(MajikSignatureError::serialization(format!("{field} must be a CBOR byte string"))),
    };
    Ok(B64.encode(bytes))
}

fn cbor_hash_from_value(value: &CborValue, field: &str) -> R<MajikHashJSON> {
    let algorithm = cbor_text(cbor_required(value, "alg", field)?, &format!("{field}.alg"))?;
    let bytes = cbor_bytes_base64(cbor_required(value, "hash", field)?, &format!("{field}.hash"))?;
    Ok(MajikHash::from_base64(&bytes, HashAlgorithmId::parse(&algorithm)?)?.to_json())
}

fn legacy_map_from_cbor(input: &CborValue) -> R<MjksMapJSON> {
    cbor_check_keys(input, &["version", "createdAt", "entries"], "legacy MJKSMAP")?;
    let version = cbor_u64(cbor_required(input, "version", "legacy MJKSMAP")?, "legacy MJKSMAP.version")?;
    if version != 1 {
        return Err(MajikSignatureError::serialization("Legacy MJKSMAP logical version must be 1"));
    }
    let created_at =
        cbor_text(cbor_required(input, "createdAt", "legacy MJKSMAP")?, "legacy MJKSMAP.createdAt")?;
    let values = cbor_array(cbor_required(input, "entries", "legacy MJKSMAP")?, "legacy MJKSMAP.entries")?;
    let entries = values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            cbor_check_keys(
                value,
                &["path", "contentHash", "size", "mimeType", "envelope"],
                "legacy MJKSMAP entry",
            )?;
            let path = cbor_text(cbor_required(value, "path", "legacy entry")?, "legacy entry.path")?;
            let content_hash = cbor_bytes_base64(
                cbor_required(value, "contentHash", "legacy entry")?,
                "legacy entry.contentHash",
            )?;
            let size = cbor_get(value, "size", "legacy entry")?
                .map(|item| cbor_u64(item, "legacy entry.size"))
                .transpose()?;
            let mime_type = cbor_get(value, "mimeType", "legacy entry")?
                .map(|item| cbor_text(item, "legacy entry.mimeType"))
                .transpose()?;
            let envelope_wire = cbor_required(value, "envelope", "legacy entry")?;
            let legacy_envelope = envelope_from_cbor(envelope_wire).map_err(|error| {
                MajikSignatureError::serialization_with_cause(
                    format!("MJKSMAP.entries[{index}].envelope is malformed"),
                    error,
                )
            })?;
            let legacy_envelope = MajikSignatureEnvelope::from_json(&legacy_envelope)?.to_json();
            Ok(crate::protocol::v1::types::MjksMapEntry {
                path,
                content_hash,
                size,
                mime_type,
                envelope: legacy_envelope,
            })
        })
        .collect::<R<Vec<_>>>()?;
    Ok(MjksMapJSON { version: 1, created_at, entries })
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
