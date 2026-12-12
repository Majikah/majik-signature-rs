//! V2-native detached batch signing and MJKSMAP verification.
//!
//! Batch sources are processed sequentially. Buffered operations accept file
//! bytes and strip supported embedded envelopes before committing the original
//! content. Reader-based signing and verification require canonical unsigned
//! bytes and hash each source in bounded chunks.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{ErrorKind, Read};
use std::sync::atomic::Ordering;

use jiff::Timestamp;
use majik_key::MajikKey;
use zeroize::Zeroizing;

use crate::core::constants::{MAX_MJKSMAP_ENTRIES, MAX_MJKSMAP_PATH_CHARS};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::streaming::config::validate_chunk_size;
use crate::core::hash::streaming::types::StreamingHashProgress;
use crate::core::hash::{HashAlgorithmId, MajikHash, MajikHashWriter};
use crate::core::signature::{SignatureHandlerRegistry, DEFAULT_SIGNATURE_ALGORITHMS};
use crate::core::time::now_iso;
use crate::protocol::v2::embed::{
    FileSignatureVerificationV2, FileVerificationV2, MajikSignatureEmbedV2, SignFileV2Options,
    VerificationKeySourceV2,
};
use crate::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use crate::protocol::v2::mjksmap::{MajikSignatureMapV2, MjksMapEntryV2};
use crate::protocol::v2::signature::MajikSignatureRecordV2;
use crate::protocol::v2::types::{
    EnvelopeAlgorithmRuleV2, EnvelopePolicyOptionsV2, EnvelopeSignerRuleV2, ExpectedSignerV2,
    FileVersionV2Input, IntegrityResultV2, MultiSigEnvelopeV2JSON, SignOptionsV2, VerificationResultV2,
};

type R<T> = MajikSignatureResult<T>;

/// Selects one V2 MJKSMAP manifest or an individual MJKSIG sidecar per file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BatchSignModeV2 {
    /// Produce one schema-V2 MJKSMAP manifest. This is the default.
    #[default]
    Map,
    /// Produce one detached MJKSIG container for each input.
    Separate,
}

/// One in-memory source file supplied to V2 detached batch signing.
#[derive(Debug, Clone, Default)]
pub struct BatchFileInputV2 {
    /// Relative path used as the manifest entry identifier.
    pub path: String,
    /// File bytes. Existing supported embedded envelopes are stripped before signing.
    pub blob: Vec<u8>,
    /// Optional MIME type hint used to select a file-format handler.
    pub mime_type: Option<String>,
}

/// A single file-specific failure captured when continue-on-error is enabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchSignFailureV2 {
    /// Path of the file that failed.
    pub path: String,
    /// Human-readable error message.
    pub error: String,
}

/// One detached signature returned when separate-output mode is selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeparateSignatureV2 {
    /// Path associated with the detached sidecar.
    pub path: String,
    /// Complete MJKSIG container bytes.
    pub blob: Vec<u8>,
}

/// Result returned by V2 batch signing. Match on mode before accessing payloads.
#[derive(Debug, Clone)]
pub enum BatchSignResultV2 {
    /// One V2 MJKSMAP manifest and its serialized container.
    Map {
        /// Validated schema-V2 manifest.
        map: MajikSignatureMapV2,
        /// Complete serialized MJKSMAP container.
        map_blob: Vec<u8>,
        /// Per-file errors captured when continue-on-error is enabled.
        failures: Vec<BatchSignFailureV2>,
    },
    /// One MJKSIG sidecar per successfully signed input.
    Separate {
        /// Successful per-file sidecars in input order.
        signatures: Vec<SeparateSignatureV2>,
        /// Per-file errors captured when continue-on-error is enabled.
        failures: Vec<BatchSignFailureV2>,
    },
}

/// Shared controls for buffered V2 batch signing.
#[derive(Debug, Clone, Default)]
pub struct BatchSignOptionsV2 {
    /// Output one MJKSMAP manifest or separate MJKSIG sidecars. Defaults to Map.
    pub mode: Option<BatchSignModeV2>,
    /// Continue signing after an individual file fails.
    pub continue_on_error: bool,
    /// Signature algorithms selected for every new signer record.
    pub algorithms: Option<Vec<String>>,
    /// Content digest algorithm. Defaults to SHA-256.
    pub hash_algorithm: Option<HashAlgorithmId>,
    /// Optional signed content-type metadata.
    pub content_type: Option<String>,
    /// Optional deterministic timestamp override.
    pub timestamp: Option<String>,
    /// Optional expiry timestamp.
    pub valid_until: Option<String>,
    /// Optional SignRoom session-context commitment.
    pub session_context_hash: Option<MajikHash>,
    /// Optional policy established by the first signer.
    pub policy: Option<EnvelopePolicyOptionsV2>,
    /// Optional signer allowlist used to establish the initial policy.
    pub expected_signers: Option<Vec<ExpectedSignerV2>>,
    /// Optional revision note recorded in the first file-version entry.
    pub message: Option<String>,
    /// Global MIME type hint used when an input does not supply one.
    pub mime_type: Option<String>,
    /// Force the generic trailing-block file handler.
    pub force_fallback: bool,
}

/// One canonical unsigned byte source supplied to streaming V2 batch signing.
pub struct StreamingBatchFileInputV2<'a> {
    /// Relative path used as the manifest entry identifier.
    pub path: String,
    /// Reader supplying canonical unsigned file bytes.
    pub reader: &'a mut dyn Read,
    /// Expected complete source length, when known.
    pub total_bytes: Option<u64>,
    /// Optional MIME type recorded in the manifest.
    pub mime_type: Option<String>,
}

/// One buffered file supplied to V2 MJKSMAP verification.
#[derive(Debug, Clone, Default)]
pub struct BatchVerifyInputV2 {
    /// Current relative path of the supplied file.
    pub path: String,
    /// File bytes. Supported embedded envelopes are stripped before hashing.
    pub blob: Vec<u8>,
    /// Optional MIME type hint used to select a file-format handler.
    pub mime_type: Option<String>,
}

/// One canonical unsigned reader supplied to V2 MJKSMAP verification.
pub struct StreamingBatchVerifyInputV2<'a> {
    /// Current relative path of the supplied file.
    pub path: String,
    /// Reader supplying canonical unsigned file bytes.
    pub reader: &'a mut dyn Read,
    /// Expected complete source length, when known.
    pub total_bytes: Option<u64>,
}

/// Progress event for one file in a streaming V2 batch operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchStreamingProgressV2 {
    /// Zero-based input index.
    pub index: usize,
    /// Number of files supplied to the batch.
    pub total_files: usize,
    /// Path of the file currently being processed.
    pub path: String,
    /// Number of bytes incorporated into the hashers so far.
    pub bytes_processed: u64,
    /// Expected complete source size, when known.
    pub total_bytes: Option<u64>,
}

/// Bounded-memory streaming controls shared by V2 batch signing and verification.
pub struct BatchStreamingOptionsV2<'a> {
    /// Read/update chunk size.
    pub chunk_size: usize,
    /// Optional maximum bytes accepted per file.
    pub max_bytes_per_file: Option<u64>,
    /// Atomic cancellation flag checked before each read operation.
    pub cancellation: Option<&'a std::sync::atomic::AtomicBool>,
    /// Optional callback invoked after each processed chunk.
    pub on_progress: Option<&'a mut dyn FnMut(BatchStreamingProgressV2)>,
}

impl Default for BatchStreamingOptionsV2<'_> {
    fn default() -> Self {
        Self {
            chunk_size: crate::core::hash::streaming::config::DEFAULT_HASH_CHUNK_SIZE,
            max_bytes_per_file: None,
            cancellation: None,
            on_progress: None,
        }
    }
}

/// Controls for buffered V2 batch verification.
#[derive(Debug, Clone, Default)]
pub struct BatchVerifyOptionsV2 {
    /// Trusted signer key sets supplied independently by the caller.
    pub expected_signers: Option<Vec<ExpectedSignerV2>>,
    /// Permit embedded public keys when a caller trust set is supplied but omits a signer.
    pub allow_embedded_signers: bool,
    /// Restrict each matched envelope to one signer fingerprint.
    pub expected_signer_id: Option<String>,
    /// Verification-time override for expiry checks.
    pub now: Option<Timestamp>,
    /// Throw when a supplied file matches neither its original path nor a manifest content hash.
    pub require_all_present: bool,
    /// Global MIME type hint used when an input does not supply one.
    pub mime_type: Option<String>,
    /// Force the generic trailing-block handler.
    pub force_fallback: bool,
}

/// Controls for streaming V2 MJKSMAP verification.
#[derive(Debug, Clone, Default)]
pub struct BatchStreamingVerifyOptionsV2 {
    /// Trusted signer key sets supplied independently by the caller.
    pub expected_signers: Option<Vec<ExpectedSignerV2>>,
    /// Permit embedded public keys when a caller trust set is supplied but omits a signer.
    pub allow_embedded_signers: bool,
    /// Restrict each matched envelope to one signer fingerprint.
    pub expected_signer_id: Option<String>,
    /// Verification-time override for expiry checks.
    pub now: Option<Timestamp>,
    /// Throw when a supplied file matches neither its original path nor a manifest content hash.
    pub require_all_present: bool,
}

/// Relationship between a supplied file and its V2 MJKSMAP entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileVerifyStatusV2 {
    /// Path or content-hash match found and all checks passed.
    Verified,
    /// Manifest entry was found, but signer or envelope verification failed.
    Invalid,
    /// The supplied path exists in the map but its content digest differs.
    Tampered,
    /// Neither the supplied path nor any manifest content digest matched.
    NotInMap,
}

/// Detailed outcome for one supplied file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileVerifyResultV2 {
    /// Current path supplied by the caller.
    pub path: String,
    /// Per-file verification status.
    pub status: FileVerifyStatusV2,
    /// Detailed V2 signature and envelope-integrity result when an entry matched.
    pub verification: Option<FileVerificationV2>,
    /// Human-readable explanation for a non-verified result or relocation.
    pub reason: Option<String>,
    /// Original manifest path when content-hash relocation succeeded.
    pub relocated_from: Option<String>,
}

/// Aggregate counts for a V2 batch verification operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BatchVerifySummaryV2 {
    /// Number of supplied files.
    pub total: usize,
    /// Number of files with valid signatures and envelope integrity.
    pub verified: usize,
    /// Number of matched entries with invalid signatures or envelope integrity.
    pub invalid: usize,
    /// Number of direct-path matches whose content has changed.
    pub tampered: usize,
    /// Number of files not represented by the manifest.
    pub not_in_map: usize,
    /// True only when every supplied file is verified and the batch is non-empty.
    pub all_valid: bool,
}

fn normalize_path(path: &str) -> R<String> {
    if path.encode_utf16().count() > MAX_MJKSMAP_PATH_CHARS
        || path
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
    {
        return Err(MajikSignatureError::validation(
            "Batch path exceeds the supported length or contains unsafe characters",
            Some("path"),
        ));
    }
    let normalized = path.trim().replace('\\', "/");
    let without_drive = if normalized.as_bytes().get(1) == Some(&b':') {
        normalized.get(2..).unwrap_or_default()
    } else {
        normalized.as_str()
    };
    let relative = without_drive.trim_start_matches('/');
    if relative.is_empty() || relative.split('/').any(|part| part.is_empty() || part == "." || part == "..") {
        return Err(MajikSignatureError::validation(
            "Batch path must be a safe normalized relative path",
            Some("path"),
        ));
    }
    Ok(relative.to_string())
}

fn assert_batch_paths(paths: &[String]) -> R<Vec<String>> {
    if paths.is_empty() {
        return Err(MajikSignatureError::validation("Batch must contain at least one file", Some("files")));
    }
    if paths.len() > MAX_MJKSMAP_ENTRIES {
        return Err(MajikSignatureError::validation(
            "Batch exceeds the configured MJKSMAP entry limit",
            Some("files"),
        ));
    }
    let mut seen = HashSet::with_capacity(paths.len());
    paths
        .iter()
        .map(|path| {
            if path.trim().is_empty() {
                return Err(MajikSignatureError::validation(
                    "Every batch file must have a non-empty path",
                    Some("path"),
                ));
            }
            let normalized = normalize_path(path)?;
            if !seen.insert(normalized.clone()) {
                return Err(MajikSignatureError::validation(
                    format!("Duplicate normalized path in batch: \"{normalized}\""),
                    Some("path"),
                ));
            }
            Ok(normalized)
        })
        .collect()
}

fn sign_file_options(options: &BatchSignOptionsV2, file_mime_type: Option<&str>) -> SignFileV2Options {
    SignFileV2Options {
        algorithms: options.algorithms.clone(),
        hash_algorithm: options.hash_algorithm,
        content_type: options.content_type.clone(),
        timestamp: options.timestamp.clone(),
        valid_until: options.valid_until.clone(),
        session_context_hash: options.session_context_hash.clone(),
        message: options.message.clone(),
        mime_type: file_mime_type.map(str::to_string).or_else(|| options.mime_type.clone()),
        force_fallback: options.force_fallback,
        policy: options.policy.clone(),
        expected_signers: options.expected_signers.clone(),
        ..SignFileV2Options::default()
    }
}

fn sign_digest_into_envelope(
    content_hash: MajikHash,
    key: &MajikKey,
    options: &BatchSignOptionsV2,
    content_type: Option<&str>,
) -> R<(MajikSignatureEnvelopeV2, MajikSignatureRecordV2)> {
    if key.is_locked() {
        return Err(MajikSignatureError::key("MajikKey is locked. Call unlock() before signing."));
    }
    if options.policy.is_some()
        && options.expected_signers.as_ref().is_some_and(|signers| !signers.is_empty())
    {
        return Err(MajikSignatureError::validation(
            "Use policy.signers instead of combining policy and expectedSigners",
            Some("policy"),
        ));
    }
    let hash_algorithm = options.hash_algorithm.unwrap_or(HashAlgorithmId::Sha256);
    if content_hash.alg() != hash_algorithm {
        return Err(MajikSignatureError::validation(
            "Computed content digest does not match hashAlgorithm",
            Some("hashAlgorithm"),
        ));
    }
    let algorithms = options.algorithms.clone().unwrap_or_else(|| {
        DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|algorithm| algorithm.to_string()).collect()
    });
    let algorithms = SignatureHandlerRegistry::resolve(&algorithms)?;
    let mut envelope = MajikSignatureEnvelopeV2::empty();
    let policy = options.policy.clone().unwrap_or_else(|| EnvelopePolicyOptionsV2 {
        signers: options
            .expected_signers
            .as_ref()
            .filter(|signers| !signers.is_empty())
            .map(|signers| EnvelopeSignerRuleV2::Allowlist { allowed_signers: signers.clone() })
            .unwrap_or(EnvelopeSignerRuleV2::Open),
        algorithms: EnvelopeAlgorithmRuleV2::Issuer,
    });
    envelope = envelope.with_policy(policy, key.fingerprint())?;
    let policy_hash = envelope
        .policy()
        .filter(|policy| policy.version == 1)
        .map(|policy| MajikSignatureEnvelopeV2::hash_policy(policy, &algorithms, Some(hash_algorithm)))
        .transpose()?;

    let timestamp = options.timestamp.clone().unwrap_or_else(now_iso);
    let previous_versions = envelope.to_json().file_versions.unwrap_or_default();
    let previous = previous_versions.last();
    let previous_version_hash = previous
        .map(|entry| MajikSignatureEnvelopeV2::hash_file_version_entry(entry, Some(hash_algorithm)))
        .transpose()?
        .map(|hash| hash.to_json());
    let version_entry = FileVersionV2Input {
        version: previous.map(|entry| entry.version + 1).unwrap_or(1),
        timestamp: timestamp.clone(),
        content_hash: content_hash.to_json(),
        previous_version_hash,
        created_by: Some(key.fingerprint().to_string()),
        message: options.message.clone(),
    };
    envelope = envelope.with_file_version(version_entry)?;
    let versions = envelope.to_json().file_versions.unwrap_or_default();
    let version_chain_hash =
        MajikSignatureEnvelopeV2::hash_file_version_chain(&versions, Some(hash_algorithm))?;

    let sign_options = SignOptionsV2 {
        algorithms: Some(algorithms),
        hash_algorithm: Some(hash_algorithm),
        content_type: options.content_type.clone().or_else(|| content_type.map(str::to_string)),
        timestamp: Some(timestamp),
        valid_until: options.valid_until.clone(),
        version_chain_hash: Some(version_chain_hash),
        session_context_hash: options.session_context_hash.clone(),
        policy_hash,
        ..SignOptionsV2::default()
    };
    let signature = MajikSignatureRecordV2::sign_digest(content_hash, key, Some(&sign_options))?;
    envelope = envelope.with_signature(&signature)?;
    Ok((envelope, signature))
}

/// V2-native detached batch signing and MJKSMAP verification.
pub struct MajikSignatureBatchV2;

impl MajikSignatureBatchV2 {
    /// Sign an in-memory V2 batch as one MJKSMAP manifest or separate MJKSIG sidecars.
    pub fn sign_batch_detached(
        files: &[BatchFileInputV2],
        key: &MajikKey,
        options: Option<&BatchSignOptionsV2>,
    ) -> R<BatchSignResultV2> {
        let defaults = BatchSignOptionsV2::default();
        let options = options.unwrap_or(&defaults);
        let normalized_paths =
            assert_batch_paths(&files.iter().map(|file| file.path.clone()).collect::<Vec<_>>())?;
        let mode = options.mode.unwrap_or_default();
        let mut failures = Vec::new();
        let mut map =
            if mode == BatchSignModeV2::Map { Some(MajikSignatureMapV2::empty(None)?) } else { None };
        let mut signatures = Vec::new();

        for (index, file) in files.iter().enumerate() {
            let path = &normalized_paths[index];
            let attempt = (|| -> R<()> {
                let file_options = sign_file_options(options, file.mime_type.as_deref());
                let signed = MajikSignatureEmbedV2::sign_file_detached(&file.blob, key, Some(&file_options))?;
                match mode {
                    BatchSignModeV2::Map => {
                        let entry = MjksMapEntryV2 {
                            path: path.clone(),
                            content_hash: signed.signature.content_hash()?.to_json(),
                            size: Some(signed.blob.len() as u64),
                            mime_type: Some(signed.mime_type).filter(|value| !value.is_empty()),
                            envelope: signed.envelope,
                        };
                        map = Some(map.take().expect("map mode creates a manifest").with_entry(entry)?);
                    }
                    BatchSignModeV2::Separate => {
                        signatures.push(SeparateSignatureV2 { path: path.clone(), blob: signed.mjksig });
                    }
                }
                Ok(())
            })();
            if let Err(error) = attempt {
                if !options.continue_on_error {
                    return Err(MajikSignatureError::new(format!(
                        "V2 batch signing failed on \"{path}\": {}",
                        error.message()
                    )));
                }
                failures.push(BatchSignFailureV2 { path: path.clone(), error: error.message().to_string() });
            }
        }

        match map {
            Some(map) => {
                let map_blob = map.to_mjksmap()?;
                Ok(BatchSignResultV2::Map { map, map_blob, failures })
            }
            None => Ok(BatchSignResultV2::Separate { signatures, failures }),
        }
    }

    /// Sign canonical unsigned reader inputs using bounded-memory V2 hashing.
    pub fn sign_batch_detached_stream(
        files: &mut [StreamingBatchFileInputV2<'_>],
        key: &MajikKey,
        options: Option<&BatchSignOptionsV2>,
        streaming: &mut BatchStreamingOptionsV2<'_>,
    ) -> R<BatchSignResultV2> {
        let defaults = BatchSignOptionsV2::default();
        let options = options.unwrap_or(&defaults);
        let normalized_paths =
            assert_batch_paths(&files.iter().map(|file| file.path.clone()).collect::<Vec<_>>())?;
        let mode = options.mode.unwrap_or_default();
        let hash_algorithm = options.hash_algorithm.unwrap_or(HashAlgorithmId::Sha256);
        let total_files = files.len();
        let chunk_size = streaming.chunk_size;
        let max_bytes = streaming.max_bytes_per_file;
        let cancellation = streaming.cancellation;
        let mut failures = Vec::new();
        let mut map =
            if mode == BatchSignModeV2::Map { Some(MajikSignatureMapV2::empty(None)?) } else { None };
        let mut signatures = Vec::new();

        for (index, file) in files.iter_mut().enumerate() {
            let path = normalized_paths[index].clone();
            let result = (|| -> R<()> {
                let mut progress_callback = |progress: StreamingHashProgress| {
                    if let Some(callback) = streaming.on_progress.as_deref_mut() {
                        callback(BatchStreamingProgressV2 {
                            index,
                            total_files,
                            path: path.clone(),
                            bytes_processed: progress.bytes_processed,
                            total_bytes: progress.total_bytes,
                        });
                    }
                };
                let mut hash_options = crate::core::hash::streaming::StreamingHashOptions {
                    chunk_size,
                    threshold_bytes: crate::core::hash::streaming::config::DEFAULT_HASH_STREAMING_THRESHOLD,
                    max_bytes,
                    total_bytes: file.total_bytes,
                    cancellation,
                    on_progress: Some(&mut progress_callback),
                };
                let hashed = crate::core::hash::streaming::hash_reader_with_algorithm(
                    file.reader,
                    hash_algorithm,
                    &mut hash_options,
                )?;
                let content_type = options
                    .content_type
                    .as_deref()
                    .or(file.mime_type.as_deref())
                    .or(options.mime_type.as_deref());
                let (envelope, signature) =
                    sign_digest_into_envelope(hashed.hash, key, options, content_type)?;
                match mode {
                    BatchSignModeV2::Map => {
                        let entry = MjksMapEntryV2 {
                            path: path.clone(),
                            content_hash: signature.content_hash()?.to_json(),
                            size: Some(hashed.bytes_processed),
                            mime_type: file.mime_type.clone().or_else(|| options.mime_type.clone()),
                            envelope: envelope.to_json(),
                        };
                        map = Some(map.take().expect("map mode creates a manifest").with_entry(entry)?);
                    }
                    BatchSignModeV2::Separate => {
                        signatures.push(SeparateSignatureV2 {
                            path: path.clone(),
                            blob: envelope.to_mjksig_bytes()?,
                        });
                    }
                }
                Ok(())
            })();
            if let Err(error) = result {
                let cancelled = cancellation.is_some_and(|flag| flag.load(Ordering::Acquire));
                if !options.continue_on_error || cancelled {
                    return Err(MajikSignatureError::new(format!(
                        "V2 streaming batch signing failed on \"{path}\": {}",
                        error.message()
                    )));
                }
                failures.push(BatchSignFailureV2 { path, error: error.message().to_string() });
            }
        }

        match map {
            Some(map) => {
                let map_blob = map.to_mjksmap()?;
                Ok(BatchSignResultV2::Map { map, map_blob, failures })
            }
            None => Ok(BatchSignResultV2::Separate { signatures, failures }),
        }
    }

    /// Verify buffered files against a V2 MJKSMAP, preferring direct paths then content hashes.
    pub fn verify_files_from_mjksmap(
        map: &MajikSignatureMapV2,
        files: &[BatchVerifyInputV2],
        options: Option<&BatchVerifyOptionsV2>,
    ) -> R<Vec<FileVerifyResultV2>> {
        let defaults = BatchVerifyOptionsV2::default();
        let options = options.unwrap_or(&defaults);
        let normalized_paths =
            assert_batch_paths(&files.iter().map(|file| file.path.clone()).collect::<Vec<_>>())?;
        let algorithms = all_manifest_hash_algorithms(map)?;
        let mut results = Vec::with_capacity(files.len());

        for (index, file) in files.iter().enumerate() {
            let path = &normalized_paths[index];
            let mime_hint = file.mime_type.as_deref().or(options.mime_type.as_deref());
            let (bytes, handler, mime_type) = MajikSignatureEmbedV2::get_unsigned_file_bytes(
                &file.blob,
                mime_hint,
                options.force_fallback,
            )?;
            let hashes = digest_bytes(&bytes, &algorithms);
            let resolved = resolve_manifest_entry(map, path, &hashes)?;
            if resolved.tampered {
                results.push(FileVerifyResultV2 {
                    path: path.clone(),
                    status: FileVerifyStatusV2::Tampered,
                    verification: None,
                    reason: Some(
                        "File content no longer matches the digest recorded at this manifest path".into(),
                    ),
                    relocated_from: None,
                });
                continue;
            }
            let Some(entry) = resolved.entry else {
                if options.require_all_present {
                    return Err(MajikSignatureError::new(format!(
                        "File \"{path}\" was not found in the V2 signature map"
                    )));
                }
                results.push(FileVerifyResultV2 {
                    path: path.clone(),
                    status: FileVerifyStatusV2::NotInMap,
                    verification: None,
                    reason: Some(format!(
                        "No V2 signature entry found for \"{path}\" by path or content hash"
                    )),
                    relocated_from: None,
                });
                continue;
            };
            let verification =
                verify_envelope_hashes(&entry.envelope, &hashes, options, &handler, &mime_type)?;
            results.push(FileVerifyResultV2 {
                path: path.clone(),
                status: if verification.valid {
                    FileVerifyStatusV2::Verified
                } else {
                    FileVerifyStatusV2::Invalid
                },
                reason: if verification.valid {
                    resolved.relocated_from.as_ref().map(|original| {
                        format!("Verified by content match; originally signed as \"{original}\"")
                    })
                } else {
                    verification.reason.clone()
                },
                verification: Some(verification),
                relocated_from: resolved.relocated_from,
            });
        }
        Ok(results)
    }

    /// Verify one-shot reader inputs against a V2 MJKSMAP in one pass per file.
    pub fn verify_files_from_mjksmap_stream(
        map: &MajikSignatureMapV2,
        files: &mut [StreamingBatchVerifyInputV2<'_>],
        options: Option<&BatchStreamingVerifyOptionsV2>,
        streaming: &mut BatchStreamingOptionsV2<'_>,
    ) -> R<Vec<FileVerifyResultV2>> {
        let defaults = BatchStreamingVerifyOptionsV2::default();
        let options = options.unwrap_or(&defaults);
        let normalized_paths =
            assert_batch_paths(&files.iter().map(|file| file.path.clone()).collect::<Vec<_>>())?;
        let algorithms = all_manifest_hash_algorithms(map)?;
        let total_files = files.len();
        let mut results = Vec::with_capacity(files.len());

        for (index, file) in files.iter_mut().enumerate() {
            let path = normalized_paths[index].clone();
            if algorithms.is_empty() {
                if options.require_all_present {
                    return Err(MajikSignatureError::new(format!(
                        "File \"{path}\" was not found in the V2 signature map"
                    )));
                }
                results.push(FileVerifyResultV2 {
                    path,
                    status: FileVerifyStatusV2::NotInMap,
                    verification: None,
                    reason: Some("The V2 manifest is empty".into()),
                    relocated_from: None,
                });
                continue;
            }

            let hashes = hash_reader_algorithms(
                file.reader,
                &algorithms,
                file.total_bytes,
                streaming,
                index,
                total_files,
                &path,
            )?;
            let resolved = resolve_manifest_entry(map, &path, &hashes)?;
            if resolved.tampered {
                results.push(FileVerifyResultV2 {
                    path,
                    status: FileVerifyStatusV2::Tampered,
                    verification: None,
                    reason: Some(
                        "Streamed content no longer matches the digest recorded at this manifest path".into(),
                    ),
                    relocated_from: None,
                });
                continue;
            }
            let Some(entry) = resolved.entry else {
                if options.require_all_present {
                    return Err(MajikSignatureError::new(format!(
                        "File \"{path}\" was not found in the V2 signature map"
                    )));
                }
                results.push(FileVerifyResultV2 {
                    path: path.clone(),
                    status: FileVerifyStatusV2::NotInMap,
                    verification: None,
                    reason: Some(format!(
                        "No V2 signature entry found for \"{path}\" by path or content hash"
                    )),
                    relocated_from: None,
                });
                continue;
            };
            let mime_type = entry.mime_type.clone().unwrap_or_default();
            let verify_options = BatchVerifyOptionsV2 {
                expected_signers: options.expected_signers.clone(),
                allow_embedded_signers: options.allow_embedded_signers,
                expected_signer_id: options.expected_signer_id.clone(),
                now: options.now,
                require_all_present: options.require_all_present,
                mime_type: None,
                force_fallback: true,
            };
            let verification =
                verify_envelope_hashes(&entry.envelope, &hashes, &verify_options, "mjksmap", &mime_type)?;
            results.push(FileVerifyResultV2 {
                path: path.clone(),
                status: if verification.valid {
                    FileVerifyStatusV2::Verified
                } else {
                    FileVerifyStatusV2::Invalid
                },
                reason: if verification.valid {
                    resolved.relocated_from.as_ref().map(|original| {
                        format!("Verified by content match; originally signed as \"{original}\"")
                    })
                } else {
                    verification.reason.clone()
                },
                verification: Some(verification),
                relocated_from: resolved.relocated_from,
            });
        }
        Ok(results)
    }

    /// Verify a V2 batch using one MajikKey as the independent trust source.
    pub fn verify_files_from_mjksmap_with_key(
        map: &MajikSignatureMapV2,
        files: &[BatchVerifyInputV2],
        key: &MajikKey,
        options: Option<&BatchVerifyOptionsV2>,
        algorithms: Option<&[String]>,
    ) -> R<Vec<FileVerifyResultV2>> {
        let selected = algorithms
            .map(|values| values.to_vec())
            .unwrap_or_else(|| DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| id.to_string()).collect());
        let signer = MajikSignatureEmbedV2::expected_signer_from_key(key, &selected)?;
        let mut configured = options.cloned().unwrap_or_default();
        configured.expected_signers = Some(vec![signer]);
        configured.allow_embedded_signers = false;
        configured.expected_signer_id = Some(key.fingerprint().to_string());
        Self::verify_files_from_mjksmap(map, files, Some(&configured))
    }

    /// Aggregate per-file outcomes into a V2 batch summary.
    pub fn summarize_batch_verification(results: &[FileVerifyResultV2]) -> BatchVerifySummaryV2 {
        let mut summary = BatchVerifySummaryV2 { total: results.len(), ..Default::default() };
        for result in results {
            match result.status {
                FileVerifyStatusV2::Verified => summary.verified += 1,
                FileVerifyStatusV2::Invalid => summary.invalid += 1,
                FileVerifyStatusV2::Tampered => summary.tampered += 1,
                FileVerifyStatusV2::NotInMap => summary.not_in_map += 1,
            }
        }
        summary.all_valid = summary.total > 0 && summary.verified == summary.total;
        summary
    }
}

struct ResolvedEntry {
    entry: Option<MjksMapEntryV2>,
    relocated_from: Option<String>,
    tampered: bool,
}

fn all_manifest_hash_algorithms(map: &MajikSignatureMapV2) -> R<Vec<HashAlgorithmId>> {
    let mut algorithms = BTreeSet::new();
    for entry in map.entries() {
        algorithms.insert(HashAlgorithmId::parse(&entry.content_hash.alg)?);
        for signature in &entry.envelope.signatures {
            algorithms.insert(HashAlgorithmId::parse(&signature.content_hash.alg)?);
            for hash in [
                signature.allowlist_hash.as_ref(),
                signature.version_chain_hash.as_ref(),
                signature.session_context_hash.as_ref(),
                signature.policy_hash.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                algorithms.insert(HashAlgorithmId::parse(&hash.alg)?);
            }
        }
        if let Some(seal) = entry.envelope.seal.as_ref() {
            algorithms.insert(HashAlgorithmId::parse(&seal.hash.alg)?);
        }
        for version in entry.envelope.file_versions.as_deref().unwrap_or_default() {
            algorithms.insert(HashAlgorithmId::parse(&version.content_hash.alg)?);
            if let Some(previous) = version.previous_version_hash.as_ref() {
                algorithms.insert(HashAlgorithmId::parse(&previous.alg)?);
            }
        }
    }
    Ok(algorithms.into_iter().collect())
}

fn digest_bytes(bytes: &[u8], algorithms: &[HashAlgorithmId]) -> HashMap<HashAlgorithmId, MajikHash> {
    algorithms.iter().copied().map(|algorithm| (algorithm, MajikHash::digest(bytes, algorithm))).collect()
}

fn hash_reader_algorithms(
    reader: &mut dyn Read,
    algorithms: &[HashAlgorithmId],
    total_bytes: Option<u64>,
    options: &mut BatchStreamingOptionsV2<'_>,
    index: usize,
    total_files: usize,
    path: &str,
) -> R<HashMap<HashAlgorithmId, MajikHash>> {
    if options.cancellation.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Err(MajikSignatureError::validation("Batch hashing was cancelled", Some("cancellation")));
    }
    if algorithms.is_empty() {
        return Ok(HashMap::new());
    }
    if !validate_chunk_size(options.chunk_size) {
        return Err(MajikSignatureError::validation(
            "chunk_size must be within the supported streaming hash range",
            Some("chunk_size"),
        ));
    }
    if let (Some(max), Some(total)) = (options.max_bytes_per_file, total_bytes) {
        if total > max {
            return Err(MajikSignatureError::validation(
                format!("Input exceeds the configured maximum of {max} bytes"),
                Some("max_bytes"),
            ));
        }
    }
    let mut writers: HashMap<HashAlgorithmId, MajikHashWriter> = algorithms
        .iter()
        .copied()
        .map(|algorithm| (algorithm, MajikHash::create_writer(algorithm)))
        .collect();
    let mut allocation = Vec::new();
    allocation.try_reserve_exact(options.chunk_size).map_err(|error| {
        MajikSignatureError::with_cause("Unable to allocate V2 batch hashing buffer", error)
    })?;
    allocation.resize(options.chunk_size, 0);
    let mut buffer = Zeroizing::new(allocation);
    let mut bytes_processed = 0u64;

    loop {
        if options.cancellation.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Err(MajikSignatureError::validation("Batch hashing was cancelled", Some("cancellation")));
        }
        let count = match reader.read(&mut buffer[..]) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(MajikSignatureError::with_cause("Failed to read V2 batch source", error))
            }
        };
        let count = u64::try_from(count)
            .map_err(|_| MajikSignatureError::validation("Input byte count exceeds u64", Some("source")))?;
        let next = bytes_processed
            .checked_add(count)
            .ok_or_else(|| MajikSignatureError::validation("Input byte count overflowed", Some("source")))?;
        if options.max_bytes_per_file.is_some_and(|limit| next > limit) {
            return Err(MajikSignatureError::validation(
                format!(
                    "Input exceeds the configured maximum of {} bytes",
                    options.max_bytes_per_file.unwrap()
                ),
                Some("max_bytes"),
            ));
        }
        if let Some(expected) = total_bytes {
            if next > expected {
                return Err(MajikSignatureError::validation(
                    format!("Stream length mismatch: expected {expected} bytes, read at least {next}"),
                    Some("total_bytes"),
                ));
            }
        }
        for writer in writers.values_mut() {
            writer.update(&buffer[..count as usize])?;
        }
        bytes_processed = next;
        if let Some(callback) = options.on_progress.as_deref_mut() {
            callback(BatchStreamingProgressV2 {
                index,
                total_files,
                path: path.to_string(),
                bytes_processed,
                total_bytes,
            });
        }
    }
    if let Some(expected) = total_bytes {
        if bytes_processed != expected {
            return Err(MajikSignatureError::validation(
                format!("Stream length mismatch: expected {expected} bytes, read {bytes_processed}"),
                Some("total_bytes"),
            ));
        }
    }
    writers.into_iter().map(|(algorithm, mut writer)| Ok((algorithm, writer.digest()?))).collect()
}

fn resolve_manifest_entry(
    map: &MajikSignatureMapV2,
    path: &str,
    hashes: &HashMap<HashAlgorithmId, MajikHash>,
) -> R<ResolvedEntry> {
    if let Some(direct) = map.get_by_path(path)? {
        let expected = MajikHash::from_json(&direct.content_hash)?;
        let actual = hashes.get(&expected.alg());
        return Ok(ResolvedEntry {
            entry: Some(direct.clone()),
            relocated_from: None,
            tampered: !actual.is_some_and(|value| value.equals(&expected)),
        });
    }
    for entry in map.entries() {
        let expected = MajikHash::from_json(&entry.content_hash)?;
        if hashes.get(&expected.alg()).is_some_and(|actual| actual.equals(&expected)) {
            return Ok(ResolvedEntry {
                entry: Some(entry.clone()),
                relocated_from: Some(entry.path.clone()),
                tampered: false,
            });
        }
    }
    Ok(ResolvedEntry { entry: None, relocated_from: None, tampered: false })
}

fn verify_envelope_hashes(
    input: &MultiSigEnvelopeV2JSON,
    hashes: &HashMap<HashAlgorithmId, MajikHash>,
    options: &BatchVerifyOptionsV2,
    handler: &str,
    mime_type: &str,
) -> R<FileVerificationV2> {
    let envelope = MajikSignatureEnvelopeV2::from_json(input.clone())?;
    let mut trusted = HashMap::new();
    if let Some(signers) = options.expected_signers.as_ref() {
        for signer in signers {
            if trusted.insert(signer.signer_id.clone(), signer.clone()).is_some() {
                return Err(MajikSignatureError::validation(
                    "Duplicate expected signer fingerprint",
                    Some("expectedSigners"),
                ));
            }
        }
    }
    let selected: Vec<_> = envelope
        .signatures()
        .iter()
        .filter(|record| options.expected_signer_id.as_deref().is_none_or(|id| id == record.signer_id()))
        .collect();
    let mut results = Vec::new();
    let mut file_content_valid = !selected.is_empty();
    if selected.is_empty() {
        results.push(FileSignatureVerificationV2 {
            verification: VerificationResultV2 {
                valid: false,
                signer_id: options.expected_signer_id.clone(),
                timestamp: now_iso(),
                reason: Some(options.expected_signer_id.as_ref().map_or_else(
                    || "Envelope contains no signatures".to_string(),
                    |id| format!("No signature found for signerId \"{id}\""),
                )),
                ..VerificationResultV2::default()
            },
            key_source: VerificationKeySourceV2::Embedded,
            handler: handler.to_string(),
            commitment_only: false,
            revision_version: None,
        });
    } else {
        for record in selected {
            let record_json = record.to_json();
            let signer = trusted.get(record.signer_id());
            let key_source = if signer.is_some() {
                VerificationKeySourceV2::Caller
            } else {
                VerificationKeySourceV2::Embedded
            };
            let fallback = signer.cloned().unwrap_or_else(|| record.extract_public_keys());
            let content_hash = record.content_hash()?;
            let actual_hash = hashes.get(&content_hash.alg());
            let content_matches = actual_hash.is_some_and(|actual| actual.equals(&content_hash));
            if !content_matches {
                file_content_valid = false;
            }
            let mut verification = if content_matches {
                record.verify_commitment(&fallback, options.now)?
            } else {
                VerificationResultV2 {
                    valid: false,
                    signer_id: Some(record.signer_id().to_string()),
                    content_hash: Some(record_json.content_hash.clone()),
                    algorithms: Some(record.algorithms()),
                    timestamp: record.timestamp().to_string(),
                    content_type: record.content_type().map(str::to_string),
                    reason: Some("Signature contentHash does not match the supplied file bytes".into()),
                    ..VerificationResultV2::default()
                }
            };
            if signer.is_none() && options.expected_signers.is_some() && !options.allow_embedded_signers {
                verification.valid = false;
                verification.reason =
                    Some(format!("No trusted public-key set was supplied for signer {}", record.signer_id()));
            }
            results.push(FileSignatureVerificationV2 {
                verification,
                key_source,
                handler: handler.to_string(),
                commitment_only: false,
                revision_version: None,
            });
        }
    }
    let policy_integrity = envelope.verify_policy_integrity();
    let version_chain_integrity = envelope.verify_version_chain_integrity();
    let seal_integrity = if envelope.is_sealed() {
        envelope.verify_seal()
    } else {
        IntegrityResultV2 { valid: true, reason: None }
    };
    let signatures_valid = results.iter().all(|entry| entry.verification.valid);
    let valid =
        signatures_valid && policy_integrity.valid && version_chain_integrity.valid && seal_integrity.valid;
    let reason = if valid {
        None
    } else {
        results
            .iter()
            .find_map(|entry| {
                (!entry.verification.valid).then(|| entry.verification.reason.clone()).flatten()
            })
            .or_else(|| policy_integrity.reason.clone())
            .or_else(|| version_chain_integrity.reason.clone())
            .or_else(|| seal_integrity.reason.clone())
            .or_else(|| Some("V2 batch verification failed".into()))
    };
    Ok(FileVerificationV2 {
        valid,
        revision_aware: false,
        file_content_valid,
        results,
        envelope: Some(envelope.to_json()),
        handler: handler.to_string(),
        mime_type: mime_type.to_string(),
        policy_integrity,
        version_chain_integrity,
        seal_integrity,
        reason,
    })
}
