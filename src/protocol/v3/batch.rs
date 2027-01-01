//! Bounded buffered and streaming V3 MJKSMAP creation and authenticated verification.

use std::collections::BTreeSet;
use std::io::Read;

use serde::{Deserialize, Serialize};

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::MajikHash;
use crate::protocol::v3::mjksmap::{
    normalize_mjksmap_path_v3, CreateMjksMapV3Options, MjksMapEntryV3, MjksMapFileV3, MjksMapV3,
    MjksMapVerificationV3,
};
use crate::protocol::v3::types::{EnvelopeVerificationV3, MultiSigEnvelopeV3JSON, VerifyEnvelopeOptionsV3};

type R<T> = MajikSignatureResult<T>;

/// A single V3 batch input backed by a caller-owned reader.
///
/// The reader is consumed from its current position. The helper enforces the
/// per-file and aggregate limits before returning owned bytes.
pub struct MjksMapStreamingInputV3<'a, T: Read> {
    /// Relative file path.
    pub path: &'a str,
    /// Source reader for the exact file bytes.
    pub reader: &'a mut T,
}

/// Read bounded batch inputs without allowing a reader to exceed configured limits.
///
/// Returns canonical relative paths paired with the exact bytes read from each
/// reader. Duplicate normalized paths, empty inputs, oversized files, and
/// aggregate-size overflow are rejected.
pub fn read_mjksmap_streaming_inputs_v3<T: Read>(
    inputs: &mut [MjksMapStreamingInputV3<'_, T>],
    limits: MjksMapBatchLimitsV3,
) -> R<Vec<(String, Vec<u8>)>> {
    if inputs.is_empty() || inputs.len() > limits.max_files {
        return Err(MajikSignatureError::validation(
            "V3 MJKSMAP batch file count is empty or exceeds the configured limit",
            Some("files"),
        ));
    }

    let read_ceiling = limits.max_file_bytes.checked_add(1).ok_or_else(|| {
        MajikSignatureError::validation("V3 MJKSMAP per-file size limit overflow", Some("files"))
    })?;
    let read_ceiling = u64::try_from(read_ceiling).map_err(|_| {
        MajikSignatureError::validation("V3 MJKSMAP per-file size limit is unsupported", Some("files"))
    })?;
    let mut seen_paths = BTreeSet::new();
    let mut total_bytes = 0usize;
    let mut output = Vec::with_capacity(inputs.len());

    for input in inputs {
        let path = normalize_mjksmap_path_v3(input.path)?;
        if !seen_paths.insert(path.clone()) {
            return Err(MajikSignatureError::validation(
                format!("Duplicate normalized V3 MJKSMAP batch path: {path}"),
                Some("path"),
            ));
        }

        let mut content = Vec::new();
        (&mut *input.reader).take(read_ceiling).read_to_end(&mut content).map_err(|error| {
            MajikSignatureError::validation(
                format!("Unable to read V3 MJKSMAP batch input {path}: {error}"),
                Some("reader"),
            )
        })?;

        if content.is_empty() || content.len() > limits.max_file_bytes {
            return Err(MajikSignatureError::validation(
                format!("Batch file {path} is empty or exceeds the per-file size limit"),
                Some("content"),
            ));
        }
        total_bytes = total_bytes.checked_add(content.len()).ok_or_else(|| {
            MajikSignatureError::validation("V3 MJKSMAP aggregate byte count overflow", Some("files"))
        })?;
        if total_bytes > limits.max_total_bytes {
            return Err(MajikSignatureError::validation(
                "V3 MJKSMAP batch exceeds the aggregate byte limit",
                Some("files"),
            ));
        }
        output.push((path, content));
    }

    Ok(output)
}

/// One in-memory V3 batch input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MjksMapBatchInputV3 {
    /// Relative file path.
    pub path: String,
    /// Exact source bytes.
    pub content: Vec<u8>,
    /// Signed logical V3 envelope for this file.
    pub envelope: MultiSigEnvelopeV3JSON,
}

/// Resource ceilings for buffered V3 batch processing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MjksMapBatchLimitsV3 {
    /// Maximum entries.
    pub max_files: usize,
    /// Maximum bytes for one file.
    pub max_file_bytes: usize,
    /// Maximum aggregate input bytes.
    pub max_total_bytes: usize,
}
impl Default for MjksMapBatchLimitsV3 {
    fn default() -> Self {
        Self {
            max_files: crate::core::constants::MAX_MJKSMAP_ENTRIES,
            max_file_bytes: crate::core::constants::MAX_ENVELOPE_BYTES,
            max_total_bytes: crate::core::constants::MAX_MJKSMAP_BYTES,
        }
    }
}

/// Verification result for one nested file envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MjksMapBatchEntryVerificationV3 {
    /// Canonical relative path.
    pub path: String,
    /// Supplied content size.
    pub size: usize,
    /// Manifest size and digest checks.
    pub digest_valid: bool,
    /// Nested file-envelope result.
    pub envelope_verification: EnvelopeVerificationV3,
    /// Combined per-file status.
    pub valid: bool,
    /// Failure reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Aggregate V3 MJKSMAP batch verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MjksMapBatchVerificationV3 {
    /// Canonical root digest check.
    pub root_valid: bool,
    /// Caller-trusted root issuer envelope check.
    pub root_authenticated: bool,
    /// Exact manifest coverage check.
    pub coverage_valid: bool,
    /// All per-file size and digest checks.
    pub content_valid: bool,
    /// Overall status including root trust and every nested signature.
    pub valid: bool,
    /// Root-envelope verification result.
    pub root_envelope: EnvelopeVerificationV3,
    /// Manifest content result.
    pub manifest: MjksMapVerificationV3,
    /// Per-file nested-envelope results.
    pub entries: Vec<MjksMapBatchEntryVerificationV3>,
    /// Files verified successfully.
    pub verified_files: usize,
    /// Files that failed verification.
    pub failed_files: usize,
    /// Aggregate failure reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn validate_limits(inputs: &[MjksMapBatchInputV3], limits: MjksMapBatchLimitsV3) -> R<usize> {
    if inputs.is_empty() || inputs.len() > limits.max_files {
        return Err(MajikSignatureError::validation(
            "V3 MJKSMAP batch file count is empty or exceeds the configured limit",
            Some("files"),
        ));
    }
    let mut total = 0usize;
    for input in inputs {
        if input.content.is_empty() || input.content.len() > limits.max_file_bytes {
            return Err(MajikSignatureError::validation(
                format!("Batch file {} is empty or exceeds the per-file size limit", input.path),
                Some("content"),
            ));
        }
        total = total.checked_add(input.content.len()).ok_or_else(|| {
            MajikSignatureError::validation("V3 MJKSMAP aggregate byte count overflow", Some("files"))
        })?;
        if total > limits.max_total_bytes {
            return Err(MajikSignatureError::validation(
                "V3 MJKSMAP batch exceeds the aggregate byte limit",
                Some("files"),
            ));
        }
        if input.envelope.version != 3 || input.envelope.signatures.is_empty() {
            return Err(MajikSignatureError::validation(
                format!("Batch file {} does not contain a signed V3 envelope", input.path),
                Some("envelope"),
            ));
        }
        let signature = input.envelope.signatures.first().ok_or_else(|| {
            MajikSignatureError::validation("V3 batch envelope has no signature record", Some("envelope"))
        })?;
        let committed = MajikHash::from_json(&signature.content_hash)?;
        if !MajikHash::digest(&input.content, committed.alg()).equals(&committed) {
            return Err(MajikSignatureError::validation(
                format!("Batch file {} does not match its signed content digest", input.path),
                Some("content"),
            ));
        }
        normalize_mjksmap_path_v3(&input.path)?;
    }
    Ok(total)
}

/// Create an issuer-authenticated V3 manifest from bounded file inputs.
pub fn create_mjksmap_batch_v3(
    inputs: &[MjksMapBatchInputV3],
    issuer: &majik_key::MajikKey,
    options: &CreateMjksMapV3Options,
    limits: MjksMapBatchLimitsV3,
) -> R<MjksMapV3> {
    validate_limits(inputs, limits)?;
    let mut entries = Vec::with_capacity(inputs.len());
    for input in inputs {
        let signature = input.envelope.signatures.first().ok_or_else(|| {
            MajikSignatureError::validation(
                "V3 batch envelope is missing its first signature",
                Some("envelope"),
            )
        })?;
        entries.push(MjksMapEntryV3 {
            path: normalize_mjksmap_path_v3(&input.path)?,
            content_hash: signature.content_hash.clone(),
            size: Some(input.content.len() as u64),
            mime_type: signature.content_type.clone(),
            envelope: input.envelope.clone(),
        });
    }
    MjksMapV3::create(entries, issuer, options)
}

/// Verify the manifest root, exact file coverage, and each nested file envelope.
pub fn verify_mjksmap_batch_v3(
    manifest: &MjksMapV3,
    files: &[MjksMapBatchInputV3],
    options: &VerifyEnvelopeOptionsV3,
    limits: MjksMapBatchLimitsV3,
) -> R<MjksMapBatchVerificationV3> {
    validate_limits(files, limits)?;
    let file_refs = files
        .iter()
        .map(|file| MjksMapFileV3 { path: &file.path, content: &file.content })
        .collect::<Vec<_>>();
    let manifest_result = manifest.verify_files(&file_refs)?;
    let root_envelope = manifest.verify_root(options)?;
    let mut entries = Vec::with_capacity(files.len());
    for file in files {
        let entry = manifest.verify_entry(&file.path, &file.content, options)?;
        let envelope_verification = entry.envelope_verification.clone().unwrap_or_default();
        let valid = entry.valid && envelope_verification.valid;
        entries.push(MjksMapBatchEntryVerificationV3 {
            path: entry.path,
            size: file.content.len(),
            digest_valid: entry.digest_matches && entry.size_matches,
            envelope_verification,
            valid,
            reason: entry.reason,
        });
    }
    let verified_files = entries.iter().filter(|entry| entry.valid).count();
    let failed_files = entries.len().saturating_sub(verified_files);
    let root_authenticated = root_envelope.valid;
    let valid = manifest_result.root_valid
        && manifest_result.coverage_valid
        && manifest_result.content_valid
        && root_authenticated
        && failed_files == 0;
    Ok(MjksMapBatchVerificationV3 {
        root_valid: manifest_result.root_valid,
        root_authenticated,
        coverage_valid: manifest_result.coverage_valid,
        content_valid: manifest_result.content_valid,
        valid,
        root_envelope,
        manifest: manifest_result,
        entries,
        verified_files,
        failed_files,
        reason: (!valid)
            .then(|| "MJKSMAP batch root, coverage, content or signature verification failed".to_string()),
    })
}
