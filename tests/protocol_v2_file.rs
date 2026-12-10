//! V2-native file workflows must round-trip embedded and detached evidence.

mod common;

use std::io::Cursor;

use common::new_key;
use majik_signature::core::hash::streaming::config::MIN_HASH_CHUNK_SIZE;
use majik_signature::core::hash::streaming::types::{StreamingHashOptions, StreamingHashProgress};
use majik_signature::protocol::v2::{
    EnvelopeInputV2, MajikSignatureEmbedV2, SignFileV2Options, VerificationKeySourceV2, VerifyFileV2Options,
};
use majik_signature::DEFAULT_SIGNATURE_ALGORITHMS;
use majik_signature::{
    create_mjks_map_entry_v2_from_reader, MajikSignatureEnvelopeV2, MajikSignatureRecordV2,
};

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

#[test]
fn v2_manifest_entry_builder_hashes_reader_sources_with_bounded_memory() {
    let key = new_key("v2-streaming-manifest");
    let content = vec![0x5a; 180_000];
    let signature = MajikSignatureRecordV2::sign(&content, &key, None).unwrap();
    let expected_hash = signature.content_hash().unwrap();
    let envelope = MajikSignatureEnvelopeV2::empty().with_signature(&signature).unwrap();

    let (entry, progress_bytes) = {
        let mut progress_bytes = Vec::new();
        let mut on_progress = |progress: StreamingHashProgress| {
            progress_bytes.push(progress.bytes_processed);
        };
        let mut options = StreamingHashOptions {
            chunk_size: MIN_HASH_CHUNK_SIZE,
            max_bytes: Some(content.len() as u64),
            total_bytes: Some(content.len() as u64),
            on_progress: Some(&mut on_progress),
            ..Default::default()
        };

        let entry = create_mjks_map_entry_v2_from_reader(
            "large/streamed.bin",
            Cursor::new(content.as_slice()),
            &envelope,
            Some("application/octet-stream"),
            Some(&mut options),
        )
        .unwrap();
        (entry, progress_bytes)
    };

    assert_eq!(entry.size, Some(content.len() as u64));
    assert_eq!(entry.content_hash, expected_hash.to_json());
    assert_eq!(entry.mime_type.as_deref(), Some("application/octet-stream"));
    assert!(progress_bytes.len() >= 2);
    assert_eq!(progress_bytes.last().copied(), Some(content.len() as u64));
}

#[test]
fn v2_manifest_entry_builder_enforces_stream_size_and_maximum() {
    let key = new_key("v2-streaming-manifest-limits");
    let content = b"stream limit validation";
    let signature = MajikSignatureRecordV2::sign(content, &key, None).unwrap();
    let envelope = MajikSignatureEnvelopeV2::empty().with_signature(&signature).unwrap();

    let mut options = StreamingHashOptions {
        chunk_size: MIN_HASH_CHUNK_SIZE,
        max_bytes: Some(content.len() as u64 - 1),
        ..Default::default()
    };
    let error = create_mjks_map_entry_v2_from_reader(
        "small.txt",
        Cursor::new(content),
        &envelope,
        Some("text/plain"),
        Some(&mut options),
    )
    .unwrap_err();
    assert!(error.to_string().contains("maxBytes"));
}


#[test]
fn v2_detached_file_verification_honors_valid_until_before_and_after_expiry() {
    let key = new_key("v2-detached-expiry");
    let algorithms = DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| (*id).to_string()).collect::<Vec<_>>();
    let trusted = MajikSignatureEmbedV2::expected_signer_from_key(&key, &algorithms).unwrap();
    let content = b"V2 detached expiry-boundary fixture";
    let signed = MajikSignatureEmbedV2::sign_file_detached(
        content,
        &key,
        Some(&SignFileV2Options {
            content_type: Some("text/plain".into()),
            timestamp: Some("2026-06-01T00:00:00.000Z".into()),
            valid_until: Some("2026-07-01T00:00:00.000Z".into()),
            mime_type: Some("text/plain".into()),
            force_fallback: true,
            ..SignFileV2Options::default()
        }),
    )
    .unwrap();

    let before: jiff::Timestamp = "2026-06-15T00:00:00.000Z".parse().unwrap();
    let after: jiff::Timestamp = "2026-07-02T00:00:00.000Z".parse().unwrap();
    let before_result = MajikSignatureEmbedV2::verify_file_detached(
        content,
        &EnvelopeInputV2::Mjksig(signed.mjksig.clone()),
        Some(&VerifyFileV2Options {
            expected_signers: Some(vec![trusted.clone()]),
            allow_embedded_signers: false,
            now: Some(before),
            mime_type: Some("text/plain".into()),
            force_fallback: true,
        }),
    )
    .unwrap();
    assert!(before_result.valid);
    assert!(before_result.results.iter().all(|entry| entry.verification.valid));

    let after_result = MajikSignatureEmbedV2::verify_file_detached(
        content,
        &EnvelopeInputV2::Mjksig(signed.mjksig),
        Some(&VerifyFileV2Options {
            expected_signers: Some(vec![trusted]),
            allow_embedded_signers: false,
            now: Some(after),
            mime_type: Some("text/plain".into()),
            force_fallback: true,
        }),
    )
    .unwrap();
    assert!(!after_result.valid);
    assert!(after_result.results.iter().all(|entry| entry.verification.expired == Some(true)));
}

#[test]
fn v2_detached_policy_supports_five_allowlisted_signers() {
    let keys = [
        new_key("v2-detached-five-issuer"),
        new_key("v2-detached-five-signer-2"),
        new_key("v2-detached-five-signer-3"),
        new_key("v2-detached-five-signer-4"),
        new_key("v2-detached-five-signer-5"),
    ];
    let algorithms = DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| (*id).to_string()).collect::<Vec<_>>();
    let trusted = keys
        .iter()
        .map(|key| MajikSignatureEmbedV2::expected_signer_from_key(key, &algorithms).unwrap())
        .collect::<Vec<_>>();
    let content = b"V2 detached five-signer allowlist fixture";
    let mut detached = MajikSignatureEmbedV2::sign_file_detached(
        content,
        &keys[0],
        Some(&SignFileV2Options {
            expected_signers: Some(trusted.clone()),
            content_type: Some("text/plain".into()),
            timestamp: Some("2026-08-01T10:00:00.000Z".into()),
            mime_type: Some("text/plain".into()),
            force_fallback: true,
            ..SignFileV2Options::default()
        }),
    )
    .unwrap();

    for (index, key) in keys.iter().enumerate().skip(1) {
        let current_envelope = MajikSignatureEnvelopeV2::from_json(detached.envelope.clone()).unwrap();
        detached = MajikSignatureEmbedV2::sign_file_detached(
            content,
            key,
            Some(&SignFileV2Options {
                existing_envelope: Some(EnvelopeInputV2::Envelope(Box::new(current_envelope))),
                timestamp: Some(format!("2026-08-01T10:{:02}:00.000Z", index * 5)),
                mime_type: Some("text/plain".into()),
                force_fallback: true,
                ..SignFileV2Options::default()
            }),
        )
        .unwrap();
    }

    assert_eq!(detached.envelope.signatures.len(), 5);
    assert_eq!(detached.envelope.file_versions.as_ref().unwrap().len(), 5);
    let verified = MajikSignatureEmbedV2::verify_file_detached(
        content,
        &EnvelopeInputV2::Mjksig(detached.mjksig),
        Some(&VerifyFileV2Options {
            expected_signers: Some(trusted),
            allow_embedded_signers: false,
            now: Some("2026-08-01T11:00:00.000Z".parse().unwrap()),
            mime_type: Some("text/plain".into()),
            force_fallback: true,
        }),
    )
    .unwrap();
    assert!(verified.valid, "{:?}", verified.reason);
    assert_eq!(verified.results.len(), 5);
    assert!(verified.results.iter().all(|entry| entry.verification.valid));
}
