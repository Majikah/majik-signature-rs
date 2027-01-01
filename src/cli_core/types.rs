//! Port of `cli-core/types.ts`.

use crate::core::hash::HashAlgorithmId;
use serde::Serialize;
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Select embedded versus detached output for CLI signing commands.
pub enum SignMode {
    Embedded,
    Detached,
    Map,
    CosignMap,
}

#[derive(Debug, Clone)]
/// Parsed options controlling the CLI sign workflow.
pub struct SignCliOptions {
    /// Logical protocol version; defaults to 3 in the CLI parser.
    pub schema_version: u8,
    /// Optional selected signature algorithm IDs.
    pub algorithms: Option<Vec<String>>,
    /// Optional selected digest algorithm.
    pub hash_algorithm: Option<HashAlgorithmId>,
    pub input: String,
    pub key_path: String,
    pub mode: SignMode,
    pub output: Option<String>,
    pub content_type: Option<String>,
    pub timestamp: Option<String>,
    pub valid_until: Option<String>,
    pub allow_key_paths: Vec<String>,
    pub continue_on_error: bool,
    pub bundle: bool,
    pub seal: bool,
    pub tsa_token_path: Option<String>,
    pub overwrite: bool,
    pub json: bool,
    pub cosign_map_path: Option<String>,
    /// Additional identities required by a new V3 issuer policy.
    pub required_signer_ids: Vec<String>,
    /// Minimum distinct participant count in a new V3 issuer policy.
    pub quorum_size: Option<usize>,
}

#[derive(Debug, Clone)]
/// Parsed options controlling the CLI verify workflow.
pub struct VerifyCliOptions {
    /// Logical protocol version; defaults to 3 in the CLI parser.
    pub schema_version: u8,
    pub input: String,
    pub key_path: Option<String>,
    pub detached_path: Option<String>,
    pub map_path: Option<String>,
    pub order: Vec<String>,
    pub strict: bool,
    /// Public-key-only descriptors trusted by the caller for V3 verification.
    pub trusted_signer_paths: Vec<String>,
    /// Public-key-only descriptor trusted for V3 envelope sealing.
    pub trusted_sealer_path: Option<String>,
    /// Public-key-only descriptor trusted for V3 timestamp authorities.
    pub trusted_tsa_path: Option<String>,
    /// Permit cryptographic verification using embedded keys without identity trust.
    pub allow_embedded_signers: bool,
    /// Require trusted signer identities.
    pub require_trusted: bool,
    /// Require every V3 participant to have trusted signature-scope timestamp evidence.
    pub require_trusted_timestamps: bool,
    /// Maximum accepted V3 timestamp token age in milliseconds.
    pub max_timestamp_age_ms: Option<u64>,
    /// Maximum accepted V3 timestamp future skew in milliseconds.
    pub max_timestamp_future_skew_ms: Option<u64>,
    /// Require a V3 authenticated envelope seal.
    pub require_sealed: bool,
    /// Expected V3 policy hash JSON file.
    pub expected_policy_hash_path: Option<String>,
    /// Require the V3 sealer identity to be caller-trusted.
    pub require_trusted_sealer: bool,
    /// Additional required signer identities.
    pub required_signer_ids: Vec<String>,
    /// Minimum caller-trusted participant count.
    pub quorum_size: Option<usize>,
    pub json: bool,
}

#[derive(Debug, Clone)]
/// Parsed options controlling the CLI seal workflow.
pub struct SealCliOptions {
    /// Logical protocol version; defaults to 3 in the CLI parser.
    pub schema_version: u8,
    /// Optional commitment hash algorithm for V2 seals.
    pub hash_algorithm: Option<HashAlgorithmId>,
    pub input: String,
    pub key_path: String,
    pub output: Option<String>,
    pub timestamp: Option<String>,
    pub overwrite: bool,
    pub json: bool,
}

#[derive(Debug, Clone)]
/// Parsed options for the non-mutating signing-policy preflight command.
pub struct CanSignCliOptions {
    pub input: String,
    pub key_path: String,
    pub json: bool,
}

#[derive(Debug, Clone)]
/// Parsed options for non-verifying envelope inspection.
pub struct InspectCliOptions {
    pub input: String,
    pub json: bool,
}

/// Uniform command result: `{ ok, command, message, ...data }`.
#[derive(Debug, Clone, Serialize)]
/// Structured outcome returned by a CLI operation before output rendering.
pub struct CliResult {
    pub ok: bool,
    pub command: String,
    pub message: String,
    #[serde(flatten)]
    pub data: Map<String, Value>,
}

#[derive(Debug, Clone)]
/// File discovered during recursive folder selection for a CLI batch.
pub struct FolderFile {
    pub absolute_path: std::path::PathBuf,
    pub relative_path: String,
    pub bytes: Vec<u8>,
    pub size: u64,
    pub mime_type: String,
}

/// Options for creating a nonce-bound request to a V3 timestamp authority.
#[derive(Debug, Clone)]
pub struct TsaRequestCliOptions {
    /// Input signed file.
    pub input: String,
    /// Optional detached MJKSIG sidecar.
    pub detached_path: Option<String>,
    /// Selected signer identity; required when the envelope has multiple signers.
    pub signer_id: Option<String>,
    /// Original content or signature-record attestation digest scope.
    pub scope: crate::protocol::v3::types::TSADigestScopeV3,
    /// Destination JSON path for the request.
    pub output: String,
    /// Permit replacing an existing output.
    pub overwrite: bool,
    /// Emit machine-readable result.
    pub json: bool,
}

/// Options for attaching a V3 timestamp token after exact request validation.
#[derive(Debug, Clone)]
pub struct TsaAttachCliOptions {
    /// Input signed file.
    pub input: String,
    /// Optional detached MJKSIG sidecar to update.
    pub detached_path: Option<String>,
    /// V3 timestamp token JSON path.
    pub token_path: String,
    /// Exact original request JSON path.
    pub request_path: String,
    /// Signer fingerprint to which the token will be attached.
    pub signer_id: String,
    /// Optional output artifact path; omitted means update the chosen artifact in place.
    pub output: Option<String>,
    /// Permit replacing an existing separate output.
    pub overwrite: bool,
    /// Emit machine-readable result.
    pub json: bool,
}
