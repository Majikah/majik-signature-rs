//! Caller-owned signature algorithm lifecycle policy types.

use serde::{Deserialize, Serialize};

/// Current lifecycle state of a signature algorithm in deployment policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureAlgorithmLifecycleStatus {
    /// New signatures and verification are allowed.
    Active,
    /// Existing signatures may be verified; new signatures are prohibited.
    VerifyOnly,
    /// Signing and verification are prohibited.
    Disabled,
    /// The policy source cannot establish a lifecycle state.
    Unknown,
}

impl SignatureAlgorithmLifecycleStatus {
    /// Return the stable wire identifier for this lifecycle state.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::VerifyOnly => "verify-only",
            Self::Disabled => "disabled",
            Self::Unknown => "unknown",
        }
    }
}

/// Operation for which an algorithm is being evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignatureAlgorithmOperation {
    /// Create a new signature.
    Sign,
    /// Verify an existing signature.
    Verify,
}

/// One algorithm lifecycle policy lookup request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignatureAlgorithmPolicyRequest {
    /// Canonical registered algorithm identifier.
    pub algorithm: String,
    /// Requested operation.
    pub operation: SignatureAlgorithmOperation,
}

/// Lifecycle resolution returned by an application policy source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignatureAlgorithmPolicyResolution {
    /// Algorithm identifier to which this resolution applies.
    pub algorithm: String,
    /// Current lifecycle status.
    pub status: SignatureAlgorithmLifecycleStatus,
    /// Stable caller-defined policy source identifier.
    pub source_id: Option<String>,
    /// Optional diagnostic reason safe for logs.
    pub reason: Option<String>,
}

/// Machine-readable result of one algorithm lifecycle lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignatureAlgorithmPolicyEvaluation {
    /// Canonical algorithm identifier.
    pub algorithm: String,
    /// Evaluated operation.
    pub operation: SignatureAlgorithmOperation,
    /// Resolved lifecycle state.
    pub status: SignatureAlgorithmLifecycleStatus,
    /// Whether the requested operation is permitted.
    pub allowed: bool,
    /// Stable caller-defined policy source identifier.
    pub source_id: Option<String>,
    /// Explanation for a denied operation.
    pub reason: Option<String>,
}

/// Caller-supplied algorithm lifecycle policy resolver.
///
/// Without a provider the crate preserves its registered-algorithm default.
/// When a provider is supplied, missing, malformed, or mismatched responses
/// fail closed. The SDK performs no implicit network lookup.
pub trait SignatureAlgorithmPolicyProvider: Send + Sync + std::fmt::Debug {
    /// Resolve the lifecycle of one algorithm for one requested operation.
    fn resolve_algorithm(
        &self,
        request: &SignatureAlgorithmPolicyRequest,
    ) -> crate::core::errors::MajikSignatureResult<Option<SignatureAlgorithmPolicyResolution>>;
}
