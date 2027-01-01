use majik_signature::core::algorithm_policy::{
    evaluate_signature_algorithm_policy, SignatureAlgorithmLifecycleStatus, SignatureAlgorithmOperation,
    SignatureAlgorithmPolicyProvider, SignatureAlgorithmPolicyRequest, SignatureAlgorithmPolicyResolution,
};
use majik_signature::core::errors::MajikSignatureResult;

#[derive(Debug)]
struct StaticPolicy(SignatureAlgorithmLifecycleStatus);

impl SignatureAlgorithmPolicyProvider for StaticPolicy {
    fn resolve_algorithm(
        &self,
        request: &SignatureAlgorithmPolicyRequest,
    ) -> MajikSignatureResult<Option<SignatureAlgorithmPolicyResolution>> {
        Ok(Some(SignatureAlgorithmPolicyResolution {
            algorithm: request.algorithm.clone(),
            status: self.0,
            source_id: Some("test-policy".into()),
            reason: None,
        }))
    }
}

#[derive(Debug)]
struct MissingPolicy;

impl SignatureAlgorithmPolicyProvider for MissingPolicy {
    fn resolve_algorithm(
        &self,
        _request: &SignatureAlgorithmPolicyRequest,
    ) -> MajikSignatureResult<Option<SignatureAlgorithmPolicyResolution>> {
        Ok(None)
    }
}

#[test]
fn local_registry_default_allows_supported_algorithm_operations() {
    let result = evaluate_signature_algorithm_policy(
        &SignatureAlgorithmPolicyRequest {
            algorithm: "classic:ed25519".into(),
            operation: SignatureAlgorithmOperation::Sign,
        },
        None,
    )
    .unwrap();
    assert!(result.allowed);
    assert_eq!(result.status, SignatureAlgorithmLifecycleStatus::Active);
}

#[test]
fn active_verify_only_disabled_and_unknown_statuses_follow_operation_policy() {
    let request = SignatureAlgorithmPolicyRequest {
        algorithm: "classic:ed25519".into(),
        operation: SignatureAlgorithmOperation::Sign,
    };
    assert!(
        evaluate_signature_algorithm_policy(
            &request,
            Some(&StaticPolicy(SignatureAlgorithmLifecycleStatus::Active,))
        )
        .unwrap()
        .allowed
    );
    assert!(
        !evaluate_signature_algorithm_policy(
            &request,
            Some(&StaticPolicy(SignatureAlgorithmLifecycleStatus::VerifyOnly,))
        )
        .unwrap()
        .allowed
    );
    assert!(
        !evaluate_signature_algorithm_policy(
            &request,
            Some(&StaticPolicy(SignatureAlgorithmLifecycleStatus::Disabled,))
        )
        .unwrap()
        .allowed
    );
    assert!(
        !evaluate_signature_algorithm_policy(
            &request,
            Some(&StaticPolicy(SignatureAlgorithmLifecycleStatus::Unknown,))
        )
        .unwrap()
        .allowed
    );

    let verify =
        SignatureAlgorithmPolicyRequest { operation: SignatureAlgorithmOperation::Verify, ..request };
    assert!(
        evaluate_signature_algorithm_policy(
            &verify,
            Some(&StaticPolicy(SignatureAlgorithmLifecycleStatus::VerifyOnly,))
        )
        .unwrap()
        .allowed
    );
}

#[test]
fn missing_or_mismatched_policy_resolution_fails_closed() {
    let request = SignatureAlgorithmPolicyRequest {
        algorithm: "classic:ed25519".into(),
        operation: SignatureAlgorithmOperation::Verify,
    };
    let missing = evaluate_signature_algorithm_policy(&request, Some(&MissingPolicy)).unwrap();
    assert!(!missing.allowed);
    assert_eq!(missing.status, SignatureAlgorithmLifecycleStatus::Unknown);

    #[derive(Debug)]
    struct WrongAlgorithm;
    impl SignatureAlgorithmPolicyProvider for WrongAlgorithm {
        fn resolve_algorithm(
            &self,
            _request: &SignatureAlgorithmPolicyRequest,
        ) -> MajikSignatureResult<Option<SignatureAlgorithmPolicyResolution>> {
            Ok(Some(SignatureAlgorithmPolicyResolution {
                algorithm: "pq:ml-dsa-65".into(),
                status: SignatureAlgorithmLifecycleStatus::Active,
                source_id: None,
                reason: None,
            }))
        }
    }
    let mismatch = evaluate_signature_algorithm_policy(&request, Some(&WrongAlgorithm)).unwrap();
    assert!(!mismatch.allowed);
    assert_eq!(mismatch.status, SignatureAlgorithmLifecycleStatus::Unknown);
}

#[test]
fn provider_errors_are_reported_as_unknown_policy_not_success() {
    #[derive(Debug)]
    struct Failed;
    impl SignatureAlgorithmPolicyProvider for Failed {
        fn resolve_algorithm(
            &self,
            _request: &SignatureAlgorithmPolicyRequest,
        ) -> MajikSignatureResult<Option<SignatureAlgorithmPolicyResolution>> {
            Err(majik_signature::MajikSignatureError::validation("provider unavailable", None))
        }
    }
    let result = evaluate_signature_algorithm_policy(
        &SignatureAlgorithmPolicyRequest {
            algorithm: "classic:ed25519".into(),
            operation: SignatureAlgorithmOperation::Verify,
        },
        Some(&Failed),
    )
    .unwrap();
    assert!(!result.allowed);
    assert_eq!(result.status, SignatureAlgorithmLifecycleStatus::Unknown);
}
