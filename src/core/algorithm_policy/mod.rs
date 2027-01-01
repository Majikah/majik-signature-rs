//! Caller-owned signature algorithm lifecycle policy.

mod evaluate;
mod types;

pub use evaluate::evaluate_signature_algorithm_policy;
pub use types::{
    SignatureAlgorithmLifecycleStatus, SignatureAlgorithmOperation, SignatureAlgorithmPolicyEvaluation,
    SignatureAlgorithmPolicyProvider, SignatureAlgorithmPolicyRequest, SignatureAlgorithmPolicyResolution,
};
