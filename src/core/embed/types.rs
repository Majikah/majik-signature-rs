//! Shared file-format handler contract and generic embedding result types.

use crate::core::errors::MajikSignatureResult;

/// A per-format embed handler (TS `FormatHandler`). Async methods become sync.
pub trait FormatHandler: Send + Sync {
    fn name(&self) -> &str;
    fn supported_mime_types(&self) -> &[&'static str];
    fn can_handle(&self, bytes: &[u8], mime_type: Option<&str>) -> bool;
    fn embed(&self, bytes: &[u8], signature_json: &str) -> MajikSignatureResult<Vec<u8>>;
    fn extract(&self, bytes: &[u8]) -> MajikSignatureResult<Option<String>>;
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
    pub handler: String,
    pub mime_type: String,
}
