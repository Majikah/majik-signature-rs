//! Shared file-format handler contract and generic embedding result types.

use crate::core::errors::MajikSignatureResult;

/// A per-format embed handler (TS `FormatHandler`). Async methods become sync.
pub trait FormatHandler: Send + Sync {
    /// Return the stable name of this format handler.
    fn name(&self) -> &str;
    /// Return MIME types this handler can process.
    fn supported_mime_types(&self) -> &[&'static str];
    /// Return whether the handler recognizes the supplied bytes and optional MIME hint.
    fn can_handle(&self, bytes: &[u8], mime_type: Option<&str>) -> bool;
    /// Insert the serialized envelope into the format and return the updated bytes.
    ///
    /// # Errors
    /// Returns an error when the input format is malformed or embedding is unsupported.
    fn embed(&self, bytes: &[u8], signature_json: &str) -> MajikSignatureResult<Vec<u8>>;
    /// Extract the embedded envelope payload, when one is present.
    ///
    /// # Errors
    /// Returns an error when the file cannot be safely parsed by this handler.
    fn extract(&self, bytes: &[u8]) -> MajikSignatureResult<Option<String>>;
    /// Remove an embedded envelope and return the original file bytes.
    ///
    /// # Errors
    /// Returns an error when the file cannot be safely parsed or stripped.
    fn strip(&self, bytes: &[u8]) -> MajikSignatureResult<Vec<u8>>;
    /// Optional human-readable diagnosis of why a file could not be handled.
    fn diagnose(&self, _bytes: &[u8]) -> Option<String> {
        None
    }
}

/// Embedded file bytes and the handler/MIME metadata used to produce them.
#[derive(Debug, Clone)]
pub struct EmbedResult {
    /// TS `Blob` → raw bytes.
    pub blob: Vec<u8>,
    /// Name of the format handler that produced the returned bytes.
    pub handler: String,
    /// Resolved MIME type associated with the file.
    pub mime_type: String,
}
