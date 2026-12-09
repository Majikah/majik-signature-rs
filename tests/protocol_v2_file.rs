//! V2-native file workflows must round-trip embedded and detached evidence.

mod common;

use common::new_key;
use majik_signature::protocol::v2::{
    EnvelopeInputV2, MajikSignatureEmbedV2, SignFileV2Options, VerificationKeySourceV2, VerifyFileV2Options,
};
use majik_signature::DEFAULT_SIGNATURE_ALGORITHMS;

#[test]
fn v2_embedded_and_detached_file_workflows_round_trip() {
    let key = new_key("v2-file-workflows");
    let content = b"V2 file signing interoperability regression";
    let algorithms: Vec<String> = DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| (*id).to_string()).collect();
    let trusted = MajikSignatureEmbedV2::expected_signer_from_key(&key, &algorithms).unwrap();
    let sign_options = SignFileV2Options {
        algorithms: Some(algorithms),
        content_type: Some("text/plain".into()),
        timestamp: Some("2026-12-09T04:00:00.000Z".into()),
        mime_type: Some("text/plain".into()),
        force_fallback: true,
        ..Default::default()
    };

    let embedded = MajikSignatureEmbedV2::sign_file(content, &key, Some(&sign_options)).unwrap();
    let verify_options = VerifyFileV2Options {
        expected_signers: Some(vec![trusted.clone()]),
        allow_embedded_signers: false,
        mime_type: Some("text/plain".into()),
        force_fallback: true,
        ..Default::default()
    };
    let verified = MajikSignatureEmbedV2::verify_file(&embedded.blob, Some(&verify_options)).unwrap();
    assert!(verified.valid, "{:?}", verified.reason);
    assert_eq!(verified.results.len(), 1);
    assert!(verified.results[0].verification.valid);
    assert_eq!(verified.results[0].key_source, VerificationKeySourceV2::Caller);

    let extracted = MajikSignatureEmbedV2::extract_envelope(&embedded.blob, Some("text/plain"), true)
        .unwrap()
        .expect("the V2 envelope should be extractable");
    assert_eq!(extracted.0.version, 2);
    assert_eq!(extracted.0.signatures.len(), 1);

    let detached = MajikSignatureEmbedV2::sign_file_detached(content, &key, Some(&sign_options)).unwrap();
    assert_eq!(detached.blob, content);
    assert!(!detached.mjksig.is_empty());
    let detached_verified = MajikSignatureEmbedV2::verify_file_detached(
        content,
        &EnvelopeInputV2::Mjksig(detached.mjksig.clone()),
        Some(&verify_options),
    )
    .unwrap();
    assert!(detached_verified.valid, "{:?}", detached_verified.reason);
    assert_eq!(detached_verified.results[0].key_source, VerificationKeySourceV2::Caller);

    let tampered = b"V2 file signing interoperability regressed";
    let rejected = MajikSignatureEmbedV2::verify_file_detached(
        tampered,
        &EnvelopeInputV2::Mjksig(detached.mjksig),
        Some(&verify_options),
    )
    .unwrap();
    assert!(!rejected.valid);
    assert!(rejected.reason.is_some());
}
