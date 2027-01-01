//! Pure evaluation of caller-owned signature algorithm lifecycle policy.

use crate::core::errors::MajikSignatureResult;
use crate::core::signature::SignatureHandlerRegistry;

use super::types::{
    SignatureAlgorithmLifecycleStatus, SignatureAlgorithmOperation, SignatureAlgorithmPolicyEvaluation,
    SignatureAlgorithmPolicyProvider, SignatureAlgorithmPolicyRequest,
};

const MAX_SOURCE_ID_CHARS: usize = 128;
const MAX_REASON_CHARS: usize = 512;

type R<T> = MajikSignatureResult<T>;

fn denied(
    request: &SignatureAlgorithmPolicyRequest,
    status: SignatureAlgorithmLifecycleStatus,
    reason: impl Into<String>,
    source_id: Option<String>,
) -> SignatureAlgorithmPolicyEvaluation {
    SignatureAlgorithmPolicyEvaluation {
        algorithm: request.algorithm.clone(),
        operation: request.operation,
        status,
        allowed: false,
        source_id,
        reason: Some(reason.into()),
    }
}

/// Evaluate one algorithm operation against an optional caller-owned policy.
///
/// Without a provider the registered local algorithm set remains active.
/// With a provider, only active algorithms may sign, while active and
/// verify-only algorithms may verify. Unknown, missing, mismatched and disabled
/// resolutions are denied.
pub fn evaluate_signature_algorithm_policy(
    request: &SignatureAlgorithmPolicyRequest,
    provider: Option<&dyn SignatureAlgorithmPolicyProvider>,
) -> R<SignatureAlgorithmPolicyEvaluation> {
    SignatureHandlerRegistry::require(&request.algorithm)?;
    let Some(provider) = provider else {
        return Ok(SignatureAlgorithmPolicyEvaluation {
            algorithm: request.algorithm.clone(),
            operation: request.operation,
            status: SignatureAlgorithmLifecycleStatus::Active,
            allowed: true,
            source_id: Some("local-registry-default".to_string()),
            reason: None,
        });
    };

    let resolution = match provider.resolve_algorithm(request) {
        Ok(Some(resolution)) => resolution,
        Ok(None) => {
            return Ok(denied(
                request,
                SignatureAlgorithmLifecycleStatus::Unknown,
                "Algorithm lifecycle policy was not found",
                None,
            ));
        }
        Err(_) => {
            return Ok(denied(
                request,
                SignatureAlgorithmLifecycleStatus::Unknown,
                "Algorithm policy provider failed",
                None,
            ));
        }
    };

    if resolution.algorithm != request.algorithm
        || resolution.source_id.as_ref().is_some_and(|id| id.is_empty() || id.len() > MAX_SOURCE_ID_CHARS)
        || resolution.reason.as_ref().is_some_and(|reason| reason.len() > MAX_REASON_CHARS)
    {
        return Ok(denied(
            request,
            SignatureAlgorithmLifecycleStatus::Unknown,
            "Algorithm lifecycle provider returned a malformed or mismatched resolution",
            None,
        ));
    }

    let allowed = matches!(
        (request.operation, resolution.status),
        (SignatureAlgorithmOperation::Sign, SignatureAlgorithmLifecycleStatus::Active)
            | (SignatureAlgorithmOperation::Verify, SignatureAlgorithmLifecycleStatus::Active)
            | (SignatureAlgorithmOperation::Verify, SignatureAlgorithmLifecycleStatus::VerifyOnly)
    );
    if allowed {
        return Ok(SignatureAlgorithmPolicyEvaluation {
            algorithm: request.algorithm.clone(),
            operation: request.operation,
            status: resolution.status,
            allowed: true,
            source_id: resolution.source_id,
            reason: resolution.reason,
        });
    }

    let reason = resolution.reason.unwrap_or_else(|| match resolution.status {
        SignatureAlgorithmLifecycleStatus::VerifyOnly => {
            "Algorithm is verify-only; new signatures are prohibited".to_string()
        }
        SignatureAlgorithmLifecycleStatus::Disabled => "Algorithm is disabled by caller policy".to_string(),
        SignatureAlgorithmLifecycleStatus::Unknown => "Algorithm lifecycle status is unknown".to_string(),
        SignatureAlgorithmLifecycleStatus::Active => "Algorithm operation is not permitted".to_string(),
    });
    Ok(denied(request, resolution.status, reason, resolution.source_id))
}
