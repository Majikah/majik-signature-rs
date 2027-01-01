//! Caller-configured signer identity, authorization and key lifecycle trust.

mod evaluate;
mod types;

pub use evaluate::{evaluate_signer_trust, evaluate_signer_trust_with_trusted_time, resolve_signer_trust};
pub use types::{
    IdentityTrustStatus, TrustEvaluation, TrustEvaluationContext, TrustEvaluationStatus, TrustKeyEvaluation,
    TrustProvider, TrustProviderRequest, TrustPurpose, TrustReasonCode, TrustTimeDecision,
    TrustedKeyResolution, TrustedKeyStatus, TrustedSignerResolution,
};
