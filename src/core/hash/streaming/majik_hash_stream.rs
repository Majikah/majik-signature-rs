//! Algorithm-agile reader hashing for V2 streaming signatures.

use std::io::{ErrorKind, Read};
use std::sync::atomic::Ordering;

use zeroize::Zeroizing;

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::majik_hash::MajikHash;
use crate::core::hash::registry::HashAlgorithmId;
use crate::core::hash::MajikHashWriter;

use super::config::validate_chunk_size;
use super::strategy::HashStrategy;
use super::types::{StreamingHashOptions, StreamingHashProgress};

/// Result of hashing a reader using a selected MajikHash algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikHashStreamResult {
    /// Final algorithm-tagged digest.
    pub hash: MajikHash,
    /// Total number of bytes incorporated into the digest.
    pub bytes_processed: u64,
    /// Reader operations always use the streaming strategy.
    pub strategy: HashStrategy,
    /// Caller-declared total length, when supplied.
    pub total_bytes: Option<u64>,
}

fn is_cancelled(options: &StreamingHashOptions<'_>) -> bool {
    options
        .cancellation
        .map(|flag| flag.load(Ordering::Acquire))
        .unwrap_or(false)
}

/// Hash a reader incrementally with any registered V2 hash algorithm.
///
/// The reader is consumed from its current position to EOF. The digest is
/// identical to `MajikHash::digest` over the complete byte sequence; chunk
/// boundaries and progress reporting are not part of the signed content.
pub fn hash_reader_with_algorithm<Rd: Read + ?Sized>(
    reader: &mut Rd,
    algorithm: HashAlgorithmId,
    options: &mut StreamingHashOptions<'_>,
) -> MajikSignatureResult<MajikHashStreamResult> {
    if !validate_chunk_size(options.chunk_size) {
        return Err(MajikSignatureError::validation(
            format!(
                "chunk_size must be between {} and {} bytes",
                super::config::MIN_HASH_CHUNK_SIZE,
                super::config::MAX_HASH_CHUNK_SIZE
            ),
            Some("chunk_size"),
        ));
    }

    if let (Some(max_bytes), Some(total_bytes)) = (options.max_bytes, options.total_bytes) {
        if total_bytes > max_bytes {
            return Err(MajikSignatureError::validation(
                format!("Input exceeds the configured maximum of {max_bytes} bytes"),
                Some("max_bytes"),
            ));
        }
    }

    let mut writer = MajikHashWriter::new(algorithm);
    let mut allocation = Vec::new();
    allocation
        .try_reserve_exact(options.chunk_size)
        .map_err(|error| {
            MajikSignatureError::with_cause(
                format!(
                    "Unable to allocate the {}-byte streaming hash buffer",
                    options.chunk_size
                ),
                error,
            )
        })?;
    allocation.resize(options.chunk_size, 0);
    let mut buffer = Zeroizing::new(allocation);
    let mut bytes_processed = 0u64;

    loop {
        if is_cancelled(options) {
            return Err(MajikSignatureError::validation(
                "Streaming hash was cancelled",
                Some("cancellation"),
            ));
        }

        let count = match reader.read(&mut buffer[..]) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(MajikSignatureError::with_cause(
                    "Failed to read content stream",
                    error,
                ));
            }
        };

        let count_u64 = u64::try_from(count).map_err(|_| {
            MajikSignatureError::validation(
                "Read size exceeds the supported range",
                Some("source"),
            )
        })?;
        let next = bytes_processed.checked_add(count_u64).ok_or_else(|| {
            MajikSignatureError::validation("Input byte count overflowed", Some("source"))
        })?;

        if let Some(max_bytes) = options.max_bytes {
            if next > max_bytes {
                return Err(MajikSignatureError::validation(
                    format!("Input exceeds the configured maximum of {max_bytes} bytes"),
                    Some("max_bytes"),
                ));
            }
        }
        if let Some(expected) = options.total_bytes {
            if next > expected {
                return Err(MajikSignatureError::validation(
                    format!(
                        "Stream length mismatch: expected {expected} bytes, read at least {next}"
                    ),
                    Some("total_bytes"),
                ));
            }
        }

        writer.update(&buffer[..count])?;
        bytes_processed = next;

        if let Some(callback) = options.on_progress.as_deref_mut() {
            callback(StreamingHashProgress {
                bytes_processed,
                total_bytes: options.total_bytes,
            });
        }
    }

    if let Some(expected) = options.total_bytes {
        if bytes_processed != expected {
            return Err(MajikSignatureError::validation(
                format!(
                    "Stream length mismatch: expected {expected} bytes, read {bytes_processed}"
                ),
                Some("total_bytes"),
            ));
        }
    }

    Ok(MajikHashStreamResult {
        hash: writer.finalize()?,
        bytes_processed,
        strategy: HashStrategy::Streaming,
        total_bytes: options.total_bytes,
    })
}
