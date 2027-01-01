//! Authenticated V3 MJKSMAP manifest and content-resolution primitives.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

use crate::core::cbor::deterministic::{
    decode_deterministic_cbor, encode_deterministic_cbor, DeterministicCborValue as CborValue,
};
use crate::core::constants::{MAX_ENVELOPE_BYTES, MAX_MJKSMAP_ENTRIES, MAX_MJKSMAP_PATH_CHARS};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{HashAlgorithmId, MajikHash, MajikHashJSON};
use crate::protocol::v3::envelope::MajikSignatureEnvelopeV3;
use crate::protocol::v3::handler::{CreateEnvelopeV3Options, MajikSignatureV3};
use crate::protocol::v3::types::{
    EnvelopeAlgorithmRuleV3, EnvelopePolicyOptionsV3, EnvelopeSignerRuleV3, EnvelopeVerificationV3,
    MultiSigEnvelopeV3JSON, VerifyEnvelopeOptionsV3,
};

type R<T> = MajikSignatureResult<T>;

/// Domain separator for the TypeScript-compatible V3 MJKSMAP root payload.
pub const MAJIK_MJKSMAP_V3_DOMAIN: &str = "majikah-mjksmap-manifest-v3:";
/// Required V3 MJKSMAP root hash algorithm.
pub const MJKSMAP_V3_ROOT_HASH_ALGORITHM: HashAlgorithmId = HashAlgorithmId::Sha3_512;
/// Content type asserted by the issuer's MJKSMAP root envelope.
pub const MJKSMAP_V3_CONTENT_TYPE: &str = "application/vnd.majikah.mjksmap.manifest.v3";

/// One canonical path and its nested V3 file-signature envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MjksMapEntryV3 {
    /// Canonical relative path.
    pub path: String,
    /// Algorithm-tagged content digest.
    pub content_hash: MajikHashJSON,
    /// Optional original byte length.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Optional MIME type metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Logical V3 envelope for this file.
    pub envelope: MultiSigEnvelopeV3JSON,
}

/// Complete logical V3 MJKSMAP JSON representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MjksMapV3JSON {
    /// Logical schema version, fixed to 3.
    pub version: u8,
    /// Canonical UTC creation timestamp.
    pub created_at: String,
    /// Sorted unique entries.
    pub entries: Vec<MjksMapEntryV3>,
    /// SHA3-512 digest of the canonical root payload.
    pub root_hash: MajikHashJSON,
    /// Issuer-authenticated envelope over the root payload.
    pub root_envelope: MultiSigEnvelopeV3JSON,
}

/// Creation settings for an issuer-authenticated V3 MJKSMAP manifest.
#[derive(Clone, Default)]
pub struct CreateMjksMapV3Options {
    /// Optional canonical creation timestamp.
    pub created_at: Option<String>,
    /// Optional issuer signature algorithm set.
    pub issuer_algorithms: Option<Vec<String>>,
    /// Optional issuer envelope policy.
    pub policy: Option<EnvelopePolicyOptionsV3>,
    /// Optional root-signature timestamp.
    pub timestamp: Option<String>,
    /// Optional algorithm lifecycle policy provider.
    pub algorithm_policy_provider:
        Option<std::sync::Arc<dyn crate::core::algorithm_policy::SignatureAlgorithmPolicyProvider>>,
}
impl std::fmt::Debug for CreateMjksMapV3Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateMjksMapV3Options")
            .field("created_at", &self.created_at)
            .field("issuer_algorithms", &self.issuer_algorithms)
            .field("policy", &self.policy)
            .field("timestamp", &self.timestamp)
            .field("algorithm_policy_provider", &self.algorithm_policy_provider.is_some())
            .finish()
    }
}

/// Original file content supplied for exact manifest coverage checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MjksMapFileV3<'a> {
    /// Relative path.
    pub path: &'a str,
    /// Exact original bytes.
    pub content: &'a [u8],
}

/// Outcome when resolving content against a manifest path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MjksMapResolveStatusV3 {
    PathMatch,
    PathTampered,
    Relocated,
    NotFound,
}

/// Result of resolving content by path, then digest if the path is absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MjksMapResolveResultV3 {
    /// Resolution status.
    pub status: MjksMapResolveStatusV3,
    /// Matching entry when found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<MjksMapEntryV3>,
    /// Original path when content was relocated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_path: Option<String>,
}

/// Per-file content result with optional authenticated root and nested envelope results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MjksMapEntryVerificationV3 {
    /// All checks performed for this entry passed.
    pub valid: bool,
    /// Canonical manifest path.
    pub path: String,
    /// Path resolution result.
    pub status: MjksMapResolveStatusV3,
    /// Optional byte-size check.
    pub size_matches: bool,
    /// Content digest check.
    pub digest_matches: bool,
    /// Issuer root-envelope verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_verification: Option<EnvelopeVerificationV3>,
    /// File envelope verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_verification: Option<EnvelopeVerificationV3>,
    /// Manifest entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<MjksMapEntryV3>,
    /// Original path when relocated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_path: Option<String>,
    /// Failure reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Aggregate content/root verification status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MjksMapVerificationV3 {
    /// Root digest validity.
    pub root_valid: bool,
    /// Exact file coverage validity.
    pub coverage_valid: bool,
    /// All size/content checks passed.
    pub content_valid: bool,
    /// Caller-trusted issuer root envelope valid.
    pub authenticated: bool,
    /// All checks required by the called API passed.
    pub valid: bool,
    /// Root envelope result, when checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_envelope_verification: Option<EnvelopeVerificationV3>,
    /// Per-entry results.
    pub entries: Vec<MjksMapEntryVerificationV3>,
    /// Expected entries.
    pub expected_file_count: usize,
    /// Supplied files.
    pub supplied_file_count: usize,
    /// Aggregate failure reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Immutable V3 manifest with an issuer-authenticated root envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MjksMapV3 {
    value: MjksMapV3JSON,
}

fn validate_timestamp(value: &str) -> R<()> {
    let parsed = value.parse::<jiff::Timestamp>().map_err(|error| {
        MajikSignatureError::validation_with_cause(
            "createdAt must be canonical UTC ISO-8601",
            Some("createdAt"),
            MajikSignatureError::with_cause("Timestamp parsing failed", error),
        )
    })?;
    if crate::core::time::to_iso_string(parsed) != value {
        return Err(MajikSignatureError::validation(
            "createdAt must be canonical UTC ISO-8601",
            Some("createdAt"),
        ));
    }
    Ok(())
}

/// Normalize path separators and reject empty, traversal, control and oversized paths.
pub fn normalize_mjksmap_path_v3(path: &str) -> R<String> {
    if path.is_empty() || path.len() > MAX_MJKSMAP_PATH_CHARS || path.chars().any(char::is_control) {
        return Err(MajikSignatureError::validation(
            "MJKSMAP path is empty, oversized or contains control characters",
            Some("path"),
        ));
    }
    let path = path.replace('\\', "/");
    let path = path.trim();
    let path = if path.as_bytes().get(1) == Some(&b':') { &path[2..] } else { path };
    let path = path.trim_start_matches('/');
    let segments = path.split('/').collect::<Vec<_>>();
    if segments.is_empty() || segments.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
        return Err(MajikSignatureError::validation(
            "MJKSMAP path must be a safe relative path",
            Some("path"),
        ));
    }
    Ok(segments.join("/"))
}

fn entry_hash(entry: &MjksMapEntryV3) -> R<MajikHash> {
    MajikHash::from_json(&entry.content_hash).map_err(|e| {
        MajikSignatureError::validation_with_cause(
            "MJKSMAP entry contentHash is invalid",
            Some("contentHash"),
            e,
        )
    })
}

fn canonical_entries(entries: &[MjksMapEntryV3]) -> R<Vec<MjksMapEntryV3>> {
    if entries.len() > MAX_MJKSMAP_ENTRIES {
        return Err(MajikSignatureError::validation(
            "MJKSMAP entry count exceeds the configured limit",
            Some("entries"),
        ));
    }
    let mut result = Vec::with_capacity(entries.len());
    let mut seen = BTreeSet::new();
    for entry in entries {
        let path = normalize_mjksmap_path_v3(&entry.path)?;
        if !seen.insert(path.clone()) {
            return Err(MajikSignatureError::validation(
                "MJKSMAP paths must be unique after normalization",
                Some("entries"),
            ));
        }
        entry_hash(entry)?;
        if entry.envelope.version != 3 || entry.envelope.signatures.is_empty() {
            return Err(MajikSignatureError::validation(
                "Each MJKSMAP entry requires a signed V3 envelope",
                Some("envelope"),
            ));
        }
        if entry.mime_type.as_ref().is_some_and(|v| v.is_empty() || v.len() > 1024) {
            return Err(MajikSignatureError::validation("MJKSMAP mimeType is invalid", Some("mimeType")));
        }
        let nested_size = serde_json::to_vec(&entry.envelope)
            .map_err(|e| MajikSignatureError::serialization_with_cause("Unable to size nested envelope", e))?
            .len();
        if nested_size > MAX_ENVELOPE_BYTES {
            return Err(MajikSignatureError::validation(
                "Nested MJKSMAP envelope exceeds size limit",
                Some("envelope"),
            ));
        }
        let mut copy = entry.clone();
        copy.path = path;
        result.push(copy);
    }
    result.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(result)
}

fn hash_value(hash: &MajikHashJSON) -> R<CborValue> {
    let value = MajikHash::from_json(hash)?.to_cbor();
    Ok(CborValue::Map(vec![
        ("alg".into(), CborValue::Text(value.alg)),
        ("hash".into(), CborValue::Bytes(value.hash)),
    ]))
}

fn entry_to_cbor(entry: &MjksMapEntryV3) -> R<CborValue> {
    let envelope = MajikSignatureEnvelopeV3::from_json(entry.envelope.clone())?;
    let envelope = decode_deterministic_cbor(&envelope.to_cbor_bytes()?).map_err(|e| {
        MajikSignatureError::serialization_with_cause("Unable to encode nested MJKSMAP envelope", e)
    })?;
    let mut fields = vec![
        ("path".into(), CborValue::Text(entry.path.clone())),
        ("contentHash".into(), hash_value(&entry.content_hash)?),
    ];
    if let Some(size) = entry.size {
        fields.push((
            "size".into(),
            CborValue::Integer(i64::try_from(size).map_err(|e| {
                MajikSignatureError::validation_with_cause(
                    "MJKSMAP size exceeds CBOR integer range",
                    Some("size"),
                    MajikSignatureError::with_cause("Size conversion failed", e),
                )
            })?),
        ));
    }
    if let Some(mime) = &entry.mime_type {
        fields.push(("mimeType".into(), CborValue::Text(mime.clone())));
    }
    fields.push(("envelope".into(), envelope));
    Ok(CborValue::Map(fields))
}

/// Build the canonical deterministic-CBOR manifest root payload.
pub fn build_mjksmap_root_payload_v3(created_at: &str, entries: &[MjksMapEntryV3]) -> R<Vec<u8>> {
    validate_timestamp(created_at)?;
    let entries = canonical_entries(entries)?;
    let encoded_entries = entries.iter().map(entry_to_cbor).collect::<R<Vec<_>>>()?;
    let body = encode_deterministic_cbor(&CborValue::Map(vec![
        ("version".into(), CborValue::Integer(3)),
        ("createdAt".into(), CborValue::Text(created_at.to_string())),
        ("count".into(), CborValue::Integer(encoded_entries.len() as i64)),
        ("entries".into(), CborValue::Array(encoded_entries)),
    ]))
    .map_err(|e| {
        MajikSignatureError::serialization_with_cause("Unable to encode MJKSMAP V3 root payload", e)
    })?;
    let mut output = Vec::with_capacity(MAJIK_MJKSMAP_V3_DOMAIN.len().saturating_add(body.len()));
    output.extend_from_slice(MAJIK_MJKSMAP_V3_DOMAIN.as_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

impl MjksMapV3 {
    /// Create a manifest and issue an issuer-authenticated signature envelope over its root payload.
    pub fn create(
        entries: Vec<MjksMapEntryV3>,
        issuer: &majik_key::MajikKey,
        options: &CreateMjksMapV3Options,
    ) -> R<Self> {
        let created_at = options.created_at.clone().unwrap_or_else(crate::core::time::now_iso);
        validate_timestamp(&created_at)?;
        let entries = canonical_entries(&entries)?;
        let payload = build_mjksmap_root_payload_v3(&created_at, &entries)?;
        let root_hash = MajikHash::digest(&payload, MJKSMAP_V3_ROOT_HASH_ALGORITHM);
        let policy = options.policy.clone().unwrap_or(EnvelopePolicyOptionsV3 {
            signers: EnvelopeSignerRuleV3::Open,
            algorithms: EnvelopeAlgorithmRuleV3::Issuer,
            required_signers: None,
            quorum: None,
        });
        let root_envelope = MajikSignatureV3::create_envelope(
            &payload,
            issuer,
            &CreateEnvelopeV3Options {
                signers: policy.signers,
                algorithms: policy.algorithms,
                required_signers: policy.required_signers,
                quorum: policy.quorum,
                issuer_algorithms: options.issuer_algorithms.clone(),
                hash_algorithm: Some(MJKSMAP_V3_ROOT_HASH_ALGORITHM),
                timestamp: options.timestamp.clone(),
                content_type: Some(MJKSMAP_V3_CONTENT_TYPE.to_string()),
                valid_until: None,
                session_context_hash: None,
                algorithm_policy_provider: options.algorithm_policy_provider.clone(),
            },
        )?;
        Ok(Self {
            value: MjksMapV3JSON {
                version: 3,
                created_at,
                entries,
                root_hash: root_hash.to_json(),
                root_envelope: root_envelope.to_json(),
            },
        })
    }

    /// Parse and validate the canonical manifest digest and issuer envelope shape.
    pub fn from_json(value: MjksMapV3JSON) -> R<Self> {
        if value.version != 3 {
            return Err(MajikSignatureError::validation(
                "MJKSMAP logical version must be 3",
                Some("version"),
            ));
        }
        validate_timestamp(&value.created_at)?;
        let entries = canonical_entries(&value.entries)?;
        let root_hash = MajikHash::from_json(&value.root_hash)?;
        if root_hash.alg() != MJKSMAP_V3_ROOT_HASH_ALGORITHM {
            return Err(MajikSignatureError::validation(
                "MJKSMAP rootHash must use SHA3-512",
                Some("rootHash"),
            ));
        }
        let payload = build_mjksmap_root_payload_v3(&value.created_at, &entries)?;
        if !MajikHash::digest(&payload, root_hash.alg()).equals(&root_hash) {
            return Err(MajikSignatureError::verification(
                "MJKSMAP rootHash does not match canonical manifest payload",
            ));
        }
        let root = MajikSignatureEnvelopeV3::from_json(value.root_envelope.clone())?;
        let record = root.signatures().first().ok_or_else(|| {
            MajikSignatureError::validation(
                "MJKSMAP rootEnvelope must contain an issuer signature",
                Some("rootEnvelope"),
            )
        })?;
        if !record.content_hash()?.equals(&MajikHash::digest(&payload, record.content_hash()?.alg())) {
            return Err(MajikSignatureError::verification(
                "MJKSMAP rootEnvelope does not commit to the canonical manifest payload",
            ));
        }
        Ok(Self {
            value: MjksMapV3JSON {
                version: 3,
                created_at: value.created_at,
                entries,
                root_hash: root_hash.to_json(),
                root_envelope: root.to_json(),
            },
        })
    }

    /// Return a defensive JSON representation.
    pub fn to_json(&self) -> MjksMapV3JSON {
        self.value.clone()
    }

    /// Return the canonical manifest entries.
    pub fn entries(&self) -> &[MjksMapEntryV3] {
        &self.value.entries
    }

    /// Return the manifest root digest.
    pub fn root_hash(&self) -> &MajikHashJSON {
        &self.value.root_hash
    }

    /// Return the root envelope.
    pub fn root_envelope(&self) -> R<MajikSignatureEnvelopeV3> {
        MajikSignatureEnvelopeV3::from_json(self.value.root_envelope.clone())
    }

    /// Rebuild the exact root preimage.
    pub fn manifest_payload(&self) -> R<Vec<u8>> {
        build_mjksmap_root_payload_v3(&self.value.created_at, &self.value.entries)
    }

    /// Verify the root signature with caller-owned trust requirements.
    pub fn verify_root(&self, options: &VerifyEnvelopeOptionsV3) -> R<EnvelopeVerificationV3> {
        let payload = self.manifest_payload()?;
        let stored = MajikHash::from_json(&self.value.root_hash)?;
        if !MajikHash::digest(&payload, stored.alg()).equals(&stored) {
            return Err(MajikSignatureError::verification("MJKSMAP root digest is invalid"));
        }
        let root = self.root_envelope()?;
        let mut verify_options = options.clone();
        verify_options.content = Some(payload);
        root.verify(&verify_options)
    }

    /// Verify exact path coverage, optional sizes and content digests. Does not establish issuer trust.
    pub fn verify_files(&self, files: &[MjksMapFileV3<'_>]) -> R<MjksMapVerificationV3> {
        let mut supplied = BTreeSet::new();
        let normalized = files
            .iter()
            .map(|file| {
                let path = normalize_mjksmap_path_v3(file.path)?;
                if !supplied.insert(path.clone()) {
                    return Err(MajikSignatureError::validation(
                        "Duplicate supplied MJKSMAP path",
                        Some("files"),
                    ));
                }
                Ok((path, file.content))
            })
            .collect::<R<Vec<_>>>()?;
        let expected = self.value.entries.iter().map(|e| e.path.clone()).collect::<BTreeSet<_>>();
        let coverage_valid = expected == supplied;
        let mut results = Vec::with_capacity(self.value.entries.len());
        for entry in &self.value.entries {
            let Some((_, content)) = normalized.iter().find(|(path, _)| path == &entry.path) else {
                results.push(MjksMapEntryVerificationV3 {
                    valid: false,
                    path: entry.path.clone(),
                    status: MjksMapResolveStatusV3::NotFound,
                    size_matches: false,
                    digest_matches: false,
                    root_verification: None,
                    envelope_verification: None,
                    entry: Some(entry.clone()),
                    original_path: None,
                    reason: Some("Manifest file is missing from the supplied files".into()),
                });
                continue;
            };
            let expected_hash = entry_hash(entry)?;
            let digest_matches = MajikHash::digest(content, expected_hash.alg()).equals(&expected_hash);
            let size_matches = entry.size.is_none_or(|size| u64::try_from(content.len()).ok() == Some(size));
            results.push(MjksMapEntryVerificationV3 {
                valid: digest_matches && size_matches,
                path: entry.path.clone(),
                status: if digest_matches && size_matches {
                    MjksMapResolveStatusV3::PathMatch
                } else {
                    MjksMapResolveStatusV3::PathTampered
                },
                size_matches,
                digest_matches,
                root_verification: None,
                envelope_verification: None,
                entry: Some(entry.clone()),
                original_path: None,
                reason: (!(digest_matches && size_matches))
                    .then(|| "MJKSMAP file size or digest mismatch".into()),
            });
        }
        let content_valid = results.iter().all(|r| r.valid);
        let root_hash = MajikHash::from_json(&self.value.root_hash)?;
        let root_valid = MajikHash::digest(&self.manifest_payload()?, root_hash.alg()).equals(&root_hash);
        let valid = root_valid && coverage_valid && content_valid;
        Ok(MjksMapVerificationV3 {
            root_valid,
            coverage_valid,
            content_valid,
            authenticated: false,
            valid,
            root_envelope_verification: None,
            entries: results,
            expected_file_count: expected.len(),
            supplied_file_count: files.len(),
            reason: (!valid).then(|| "MJKSMAP content coverage, size or digest validation failed".into()),
        })
    }

    /// Verify file checks and the caller-trusted issuer root signature.
    pub fn verify_authenticated_files(
        &self,
        files: &[MjksMapFileV3<'_>],
        options: &VerifyEnvelopeOptionsV3,
    ) -> R<MjksMapVerificationV3> {
        let mut result = self.verify_files(files)?;
        let root = self.verify_root(options)?;
        result.authenticated = root.valid;
        result.root_envelope_verification = Some(root.clone());
        result.valid &= root.valid;
        if !root.valid {
            result.reason =
                root.reason.clone().or_else(|| Some("MJKSMAP root envelope is not caller-trusted".into()));
        }
        Ok(result)
    }

    /// Resolve bytes by path, then by digest to detect relocation.
    pub fn resolve_entry(&self, path: &str, content: &[u8]) -> R<MjksMapResolveResultV3> {
        let normalized = normalize_mjksmap_path_v3(path)?;
        if let Some(entry) = self.value.entries.iter().find(|entry| entry.path == normalized) {
            let hash = entry_hash(entry)?;
            let matches = MajikHash::digest(content, hash.alg()).equals(&hash);
            return Ok(MjksMapResolveResultV3 {
                status: if matches {
                    MjksMapResolveStatusV3::PathMatch
                } else {
                    MjksMapResolveStatusV3::PathTampered
                },
                entry: Some(entry.clone()),
                original_path: None,
            });
        }
        for entry in &self.value.entries {
            let hash = entry_hash(entry)?;
            if MajikHash::digest(content, hash.alg()).equals(&hash) {
                return Ok(MjksMapResolveResultV3 {
                    status: MjksMapResolveStatusV3::Relocated,
                    entry: Some(entry.clone()),
                    original_path: Some(entry.path.clone()),
                });
            }
        }
        Ok(MjksMapResolveResultV3 {
            status: MjksMapResolveStatusV3::NotFound,
            entry: None,
            original_path: None,
        })
    }

    /// Verify one resolved file, its root and nested V3 envelope.
    pub fn verify_entry(
        &self,
        path: &str,
        content: &[u8],
        options: &VerifyEnvelopeOptionsV3,
    ) -> R<MjksMapEntryVerificationV3> {
        let root = self.verify_root(options)?;
        let resolved = self.resolve_entry(path, content)?;
        let Some(entry) = resolved.entry.as_ref() else {
            return Ok(MjksMapEntryVerificationV3 {
                valid: false,
                path: path.to_string(),
                status: resolved.status,
                size_matches: false,
                digest_matches: false,
                root_verification: Some(root),
                envelope_verification: None,
                entry: None,
                original_path: None,
                reason: Some("MJKSMAP entry not found".into()),
            });
        };
        let hash = entry_hash(entry)?;
        let digest_matches = MajikHash::digest(content, hash.alg()).equals(&hash);
        let size_matches = entry.size.is_none_or(|size| u64::try_from(content.len()).ok() == Some(size));
        let nested = MajikSignatureEnvelopeV3::from_json(entry.envelope.clone())?;
        let mut nested_options = options.clone();
        nested_options.content = Some(content.to_vec());
        let envelope_verification = nested.verify(&nested_options)?;
        let valid = root.valid
            && resolved.status != MjksMapResolveStatusV3::PathTampered
            && digest_matches
            && size_matches
            && envelope_verification.valid;
        Ok(MjksMapEntryVerificationV3 {
            valid,
            path: entry.path.clone(),
            status: resolved.status,
            size_matches,
            digest_matches,
            root_verification: Some(root.clone()),
            envelope_verification: Some(envelope_verification.clone()),
            entry: Some(entry.clone()),
            original_path: resolved.original_path.clone(),
            reason: if valid {
                None
            } else {
                root.reason
                    .or(envelope_verification.reason)
                    .or_else(|| Some("MJKSMAP entry verification failed".into()))
            },
        })
    }
}

impl MjksMapV3JSON {
    /// Parse and validate a V3 MJKSMAP JSON value.
    pub fn into_manifest(self) -> R<MjksMapV3> {
        MjksMapV3::from_json(self)
    }
}

fn hash_from_cbor_value(value: &CborValue, field: &str) -> R<MajikHashJSON> {
    let entries = match value {
        CborValue::Map(entries) => entries,
        _ => {
            return Err(MajikSignatureError::validation(
                format!("{field} must be a CBOR hash map"),
                Some(field),
            ))
        }
    };
    let mut alg = None;
    let mut hash = None;
    for (key, value) in entries {
        match (key.as_str(), value) {
            ("alg", CborValue::Text(value)) => alg = Some(value.clone()),
            ("hash", CborValue::Bytes(value)) => hash = Some(value.clone()),
            _ => {
                return Err(MajikSignatureError::validation(
                    format!("{field} contains invalid hash members"),
                    Some(field),
                ))
            }
        }
    }
    let alg =
        alg.ok_or_else(|| MajikSignatureError::validation(format!("{field}.alg is required"), Some(field)))?;
    let hash = hash
        .ok_or_else(|| MajikSignatureError::validation(format!("{field}.hash is required"), Some(field)))?;
    Ok(MajikHash::from_cbor(&crate::core::hash::MajikHashCBOR { alg, hash })?.to_json())
}

fn entry_from_cbor_value(value: &CborValue) -> R<MjksMapEntryV3> {
    let entries = match value {
        CborValue::Map(entries) => entries,
        _ => {
            return Err(MajikSignatureError::validation("MJKSMAP entry must be a CBOR map", Some("entries")))
        }
    };
    let map =
        entries.iter().map(|(key, value)| (key.as_str(), value)).collect::<std::collections::HashMap<_, _>>();
    if entries
        .iter()
        .any(|(key, _)| !["path", "contentHash", "size", "mimeType", "envelope"].contains(&key.as_str()))
    {
        return Err(MajikSignatureError::validation(
            "MJKSMAP entry contains unsupported fields",
            Some("entries"),
        ));
    }
    let path = match map.get("path") {
        Some(CborValue::Text(value)) => value.clone(),
        _ => return Err(MajikSignatureError::validation("MJKSMAP entry path must be text", Some("path"))),
    };
    let content_hash = hash_from_cbor_value(
        map.get("contentHash").copied().ok_or_else(|| {
            MajikSignatureError::validation("MJKSMAP contentHash is required", Some("contentHash"))
        })?,
        "contentHash",
    )?;
    let size = match map.get("size") {
        None => None,
        Some(CborValue::Integer(value)) if *value >= 0 => Some(*value as u64),
        _ => {
            return Err(MajikSignatureError::validation(
                "MJKSMAP size must be a non-negative integer",
                Some("size"),
            ))
        }
    };
    let mime_type = match map.get("mimeType") {
        None => None,
        Some(CborValue::Text(value)) => Some(value.clone()),
        _ => return Err(MajikSignatureError::validation("MJKSMAP mimeType must be text", Some("mimeType"))),
    };
    let envelope_value = map.get("envelope").copied().ok_or_else(|| {
        MajikSignatureError::validation("MJKSMAP entry envelope is required", Some("envelope"))
    })?;
    let bytes = encode_deterministic_cbor(envelope_value).map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to encode nested MJKSMAP envelope", error)
    })?;
    let envelope = MajikSignatureEnvelopeV3::from_cbor_bytes(&bytes)?.to_json();
    Ok(MjksMapEntryV3 { path, content_hash, size, mime_type, envelope })
}

impl MjksMapV3 {
    /// Encode the complete logical V3 manifest as deterministic CBOR.
    pub fn to_cbor_bytes(&self) -> R<Vec<u8>> {
        let entries = self
            .value
            .entries
            .iter()
            .map(|entry| {
                let envelope = MajikSignatureEnvelopeV3::from_json(entry.envelope.clone())?;
                let envelope = decode_deterministic_cbor(&envelope.to_cbor_bytes()?).map_err(|error| {
                    MajikSignatureError::serialization_with_cause(
                        "Unable to encode nested MJKSMAP file envelope",
                        error,
                    )
                })?;
                let mut fields = vec![
                    ("path".to_string(), CborValue::Text(entry.path.clone())),
                    ("contentHash".to_string(), hash_value(&entry.content_hash)?),
                ];
                if let Some(size) = entry.size {
                    fields.push((
                        "size".to_string(),
                        CborValue::Integer(i64::try_from(size).map_err(|error| {
                            MajikSignatureError::validation_with_cause(
                                "MJKSMAP size exceeds CBOR range",
                                Some("size"),
                                MajikSignatureError::with_cause("Size conversion failed", error),
                            )
                        })?),
                    ));
                }
                if let Some(mime_type) = &entry.mime_type {
                    fields.push(("mimeType".to_string(), CborValue::Text(mime_type.clone())));
                }
                fields.push(("envelope".to_string(), envelope));
                Ok::<CborValue, MajikSignatureError>(CborValue::Map(fields))
            })
            .collect::<R<Vec<_>>>()?;
        let root = self.root_envelope()?;
        let root = decode_deterministic_cbor(&root.to_cbor_bytes()?).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Unable to encode MJKSMAP root envelope", error)
        })?;
        let model = CborValue::Map(vec![
            ("version".into(), CborValue::Integer(3)),
            ("createdAt".into(), CborValue::Text(self.value.created_at.clone())),
            ("count".into(), CborValue::Integer(entries.len() as i64)),
            ("entries".into(), CborValue::Array(entries)),
            ("rootHash".into(), hash_value(&self.value.root_hash)?),
            ("rootEnvelope".into(), root),
        ]);
        let bytes = encode_deterministic_cbor(&model).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Unable to encode MJKSMAP V3 CBOR", error)
        })?;
        if bytes.is_empty() || bytes.len() > crate::core::constants::MAX_MJKSMAP_BYTES {
            return Err(MajikSignatureError::serialization("MJKSMAP V3 CBOR is empty or oversized"));
        }
        Ok(bytes)
    }

    /// Parse a deterministic-CBOR logical V3 MJKSMAP manifest.
    pub fn from_cbor_bytes(input: &[u8]) -> R<Self> {
        if input.is_empty() || input.len() > crate::core::constants::MAX_MJKSMAP_BYTES {
            return Err(MajikSignatureError::serialization("MJKSMAP V3 CBOR is empty or oversized"));
        }
        let decoded = decode_deterministic_cbor(input).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Unable to decode MJKSMAP V3 CBOR", error)
        })?;
        let entries = match decoded {
            CborValue::Map(entries) => entries,
            _ => {
                return Err(MajikSignatureError::validation(
                    "MJKSMAP V3 root must be a CBOR map",
                    Some("manifest"),
                ))
            }
        };
        let map = entries
            .iter()
            .map(|(key, value)| (key.as_str(), value))
            .collect::<std::collections::HashMap<_, _>>();
        let allowed = ["version", "createdAt", "count", "entries", "rootHash", "rootEnvelope"];
        if entries.len() != allowed.len() || entries.iter().any(|(key, _)| !allowed.contains(&key.as_str())) {
            return Err(MajikSignatureError::validation(
                "MJKSMAP V3 CBOR has unsupported or missing fields",
                Some("manifest"),
            ));
        }
        let version = match map.get("version") {
            Some(CborValue::Integer(3)) => 3,
            _ => {
                return Err(MajikSignatureError::validation(
                    "MJKSMAP logical version must be 3",
                    Some("version"),
                ))
            }
        };
        let created_at = match map.get("createdAt") {
            Some(CborValue::Text(value)) => value.clone(),
            _ => {
                return Err(MajikSignatureError::validation(
                    "MJKSMAP createdAt must be text",
                    Some("createdAt"),
                ))
            }
        };
        let count = match map.get("count") {
            Some(CborValue::Integer(value)) if *value >= 0 => usize::try_from(*value).map_err(|error| {
                MajikSignatureError::validation_with_cause(
                    "MJKSMAP count exceeds supported range",
                    Some("count"),
                    MajikSignatureError::with_cause("Count conversion failed", error),
                )
            })?,
            _ => {
                return Err(MajikSignatureError::validation(
                    "MJKSMAP count must be non-negative",
                    Some("count"),
                ))
            }
        };
        let entries = match map.get("entries") {
            Some(CborValue::Array(values)) if values.len() == count && count <= MAX_MJKSMAP_ENTRIES => {
                values.iter().map(entry_from_cbor_value).collect::<R<Vec<_>>>()?
            }
            _ => {
                return Err(MajikSignatureError::validation(
                    "MJKSMAP count does not match bounded entries",
                    Some("entries"),
                ))
            }
        };
        let root_hash = hash_from_cbor_value(
            map.get("rootHash").copied().ok_or_else(|| {
                MajikSignatureError::validation("MJKSMAP rootHash is required", Some("rootHash"))
            })?,
            "rootHash",
        )?;
        let root_value = map.get("rootEnvelope").copied().ok_or_else(|| {
            MajikSignatureError::validation("MJKSMAP rootEnvelope is required", Some("rootEnvelope"))
        })?;
        let root_bytes = encode_deterministic_cbor(root_value).map_err(|error| {
            MajikSignatureError::serialization_with_cause(
                "Unable to encode nested MJKSMAP root envelope",
                error,
            )
        })?;
        let root_envelope = MajikSignatureEnvelopeV3::from_cbor_bytes(&root_bytes)?.to_json();
        Self::from_json(MjksMapV3JSON { version, created_at, entries, root_hash, root_envelope })
    }

    /// Serialize in the existing MJKSMAP CBOR transport container.
    pub fn to_mjksmap_bytes(&self) -> R<Vec<u8>> {
        use crate::core::constants::{MJKSMAP_CBOR_VERSION, MJKSMAP_HEADER_LEN, MJKSMAP_MAGIC};
        let payload = self.to_cbor_bytes()?;
        let length = u32::try_from(payload.len()).map_err(|error| {
            MajikSignatureError::serialization_with_cause(
                "MJKSMAP payload exceeds transport length range",
                error,
            )
        })?;
        let mut output = Vec::with_capacity(MJKSMAP_HEADER_LEN.saturating_add(payload.len()));
        output.extend_from_slice(&MJKSMAP_MAGIC);
        output.push(MJKSMAP_CBOR_VERSION);
        output.push(0);
        output.extend_from_slice(&length.to_be_bytes());
        output.extend_from_slice(&payload);
        Ok(output)
    }

    /// Parse the existing MJKSMAP CBOR transport container with a logical V3 payload.
    pub fn from_mjksmap_bytes(input: &[u8]) -> R<Self> {
        use crate::core::constants::{
            MAX_MJKSMAP_BYTES, MJKSMAP_CBOR_VERSION, MJKSMAP_HEADER_LEN, MJKSMAP_MAGIC, MJKSMAP_MAGIC_LEN,
        };
        if input.len() < MJKSMAP_HEADER_LEN
            || input.len() > MJKSMAP_HEADER_LEN.saturating_add(MAX_MJKSMAP_BYTES)
        {
            return Err(MajikSignatureError::serialization("MJKSMAP container is truncated or oversized"));
        }
        if input[..MJKSMAP_MAGIC_LEN] != MJKSMAP_MAGIC {
            return Err(MajikSignatureError::serialization("Invalid MJKSMAP magic prefix"));
        }
        if input[MJKSMAP_MAGIC_LEN] != MJKSMAP_CBOR_VERSION || input[MJKSMAP_MAGIC_LEN + 1] != 0 {
            return Err(MajikSignatureError::validation(
                "MJKSMAP V3 requires the existing CBOR container version and zero reserved flags",
                Some("containerVersion"),
            ));
        }
        let start = MJKSMAP_MAGIC_LEN + 2;
        let declared = u32::from_be_bytes(input[start..start + 4].try_into().map_err(|error| {
            MajikSignatureError::serialization_with_cause("Invalid MJKSMAP length header", error)
        })?) as usize;
        if declared == 0
            || declared > MAX_MJKSMAP_BYTES
            || declared != input.len().saturating_sub(MJKSMAP_HEADER_LEN)
        {
            return Err(MajikSignatureError::serialization(
                "MJKSMAP declared length does not match its exact payload",
            ));
        }
        Self::from_cbor_bytes(&input[MJKSMAP_HEADER_LEN..])
    }
}
