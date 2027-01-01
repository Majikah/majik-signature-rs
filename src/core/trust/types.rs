//! Caller-configured V3 signer trust and key lifecycle models.

use serde::{Deserialize, Serialize};

/// Purpose for which an application trust source evaluates a signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustPurpose {
    /// Ordinary signature participant.
    Signer,
    /// Authenticated envelope sealer.
    Sealer,
    /// Issuer that committed the envelope policy.
    PolicyIssuer,
    /// Trusted timestamp authority.
    TimestampAuthority,
}

/// Identity state returned by the caller's trust source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentityTrustStatus {
    /// The identity is explicitly trusted.
    Trusted,
    /// The identity is explicitly not trusted.
    Untrusted,
    /// The trust source has no conclusive identity state.
    Unknown,
}

/// Current lifecycle state of one public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustedKeyStatus {
    /// The key is currently active.
    Active,
    /// The key is no longer used for new signatures.
    Retired,
    /// The key has been revoked.
    Revoked,
    /// The trust source cannot establish lifecycle state.
    Unknown,
}

/// Temporal assessment of a key at the signing instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustTimeDecision {
    /// The key was valid at the signing instant.
    Valid,
    /// The key was not valid at the signing instant.
    Invalid,
    /// Required lifecycle evidence or time was unavailable.
    Unknown,
}

/// Stable reason code for a signer-trust evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustReasonCode {
    /// No provider record was returned.
    ProviderNotFound,
    /// The provider returned malformed or inconsistent data.
    ProviderResponseInvalid,
    /// The provider explicitly marked the identity untrusted.
    IdentityUntrusted,
    /// The provider cannot establish the identity state.
    IdentityUnknown,
    /// The identity is not authorized for the requested purpose.
    PurposeNotAuthorized,
    /// Authorization was not yet valid.
    AuthorizationNotYetValid,
    /// Authorization had expired.
    AuthorizationExpired,
    /// Authorization lifecycle could not be evaluated without a signing time.
    AuthorizationTimeUnknown,
    /// The exact signer key set did not match.
    KeySetMismatch,
    /// The key was not yet valid.
    KeyNotYetValid,
    /// The key had expired at signing time.
    KeyExpired,
    /// The key had been revoked at signing time.
    KeyRevoked,
    /// The key had been retired at signing time.
    KeyRetired,
    /// The key lifecycle status is unknown.
    KeyStatusUnknown,
    /// Key lifecycle boundaries could not be evaluated.
    KeyLifecycleTimeUnknown,
    /// A claimed signing time needs independent trusted-time evidence.
    SigningTimeNotAttested,
}

/// Caller-owned request to resolve a signer for one protocol purpose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustProviderRequest {
    /// Stable Majik Key signer fingerprint.
    pub signer_id: String,
    /// Purpose for which the identity is being evaluated.
    pub purpose: TrustPurpose,
    /// Algorithms declared by the signed record.
    pub algorithms: Vec<String>,
    /// Timestamp asserted by the record; not proof of trusted time.
    pub signed_at: Option<String>,
    /// Time at which the caller evaluates current trust status.
    pub verification_time: Option<String>,
}

/// One key lifecycle assertion returned by a trust source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustedKeyResolution {
    /// Registered key or algorithm identifier.
    pub id: String,
    /// Base64-encoded public-key bytes.
    pub public_key: String,
    /// Current lifecycle state.
    pub status: TrustedKeyStatus,
    /// Earliest instant at which signatures from this key may be accepted.
    pub valid_from: Option<String>,
    /// Last instant at which signatures from this key may be accepted.
    pub valid_until: Option<String>,
    /// Effective instant from which the key is considered retired.
    pub retired_at: Option<String>,
    /// Effective instant from which the key is considered revoked.
    pub revoked_at: Option<String>,
}

/// Trust resolution for a signer identity and its complete public-key set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustedSignerResolution {
    /// Fingerprint independently resolved by the trust source.
    pub signer_id: String,
    /// Trust state for the identity itself.
    pub identity_status: IdentityTrustStatus,
    /// Protocol purposes authorized by this trust record.
    pub authorized_purposes: Vec<TrustPurpose>,
    /// Complete public-key set and lifecycle state.
    pub keys: Vec<TrustedKeyResolution>,
    /// Earliest instant at which the requested authorization is valid.
    pub authorization_valid_from: Option<String>,
    /// Last instant at which the requested authorization is valid.
    pub authorization_valid_until: Option<String>,
    /// Stable caller-defined trust-source identifier.
    pub source_id: Option<String>,
}

/// Time context for evaluating a provider resolution.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustEvaluationContext {
    /// Timestamp asserted by the signed record.
    pub signed_at: Option<String>,
    /// Caller-selected verification time.
    pub verification_time: Option<String>,
}

/// Overall caller-trust result state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustEvaluationStatus {
    /// The identity, purpose, key set and lifecycle are all trusted.
    Trusted,
    /// An explicit trust, authorization or lifecycle check failed.
    Untrusted,
    /// The provider lacked enough authoritative evidence.
    Unknown,
}

/// Per-key state and validity assessment in a trust result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustKeyEvaluation {
    /// Key identifier.
    pub id: String,
    /// Current state returned by the provider.
    pub status: TrustedKeyStatus,
    /// Whether the key was valid at the evaluated signing instant.
    pub valid_at_signing: TrustTimeDecision,
}

/// Structured trust evaluation independent from cryptographic verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustEvaluation {
    /// Overall caller-trust result.
    pub status: TrustEvaluationStatus,
    /// Whether the provider explicitly trusts the identity.
    pub identity_trusted: bool,
    /// Whether the identity is authorized for the requested purpose and time.
    pub authorized: bool,
    /// Whether the exact complete public-key set matched.
    pub key_set_matched: bool,
    /// Per-key lifecycle decisions.
    pub key_statuses: Vec<TrustKeyEvaluation>,
    /// Stable machine-readable reasons for the result.
    pub reason_codes: Vec<TrustReasonCode>,
    /// Whether historical acceptance needs independently verified signing time.
    pub time_evidence_required: bool,
    /// Timestamp asserted by the record.
    pub signed_at: Option<String>,
    /// Evaluation instant.
    pub evaluated_at: Option<String>,
    /// Independently verified signing time, when a V3 TSA verifier supplied one.
    pub time_evidence_timestamp: Option<String>,
    /// Trust-source identifier.
    pub source_id: Option<String>,
}

/// Synchronous, application-supplied signer trust resolver.
///
/// No provider is created automatically and the SDK performs no implicit
/// network lookup. A provider may use local or remote data under application
/// control. Return None when no authoritative resolution exists.
pub trait TrustProvider: Send + Sync + std::fmt::Debug {
    /// Resolve the requested signer identity and its complete key set.
    fn resolve_signer(
        &self,
        request: &TrustProviderRequest,
    ) -> crate::core::errors::MajikSignatureResult<Option<TrustedSignerResolution>>;
}
