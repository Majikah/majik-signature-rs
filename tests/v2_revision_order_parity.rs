//! Regression coverage for TypeScript V2 revision and signing-order parity.

mod common;

use common::new_key;
use majik_signature::core::hash::HashAlgorithmId;
use majik_signature::protocol::v2::{
    EnvelopeInputV2, MajikSignatureEmbedV2, MajikSignatureEnvelopeV2, MajikSignatureMapV2,
    MjksMapEntryV2, SignFileV2Options, VerifyFileOrderV2Options, VerifyFileRevisionsV2Options,
    VerifyFileV2Options,
};

fn file_options(timestamp: &str) -> SignFileV2Options {
    SignFileV2Options {
        timestamp: Some(timestamp.to_string()),
        mime_type: Some("text/plain".into()),
        force_fallback: true,
        ..SignFileV2Options::default()
    }
}

fn verify_options(signers: Vec<majik_signature::ExpectedSignerV2>) -> VerifyFileV2Options {
    VerifyFileV2Options {
        expected_signers: Some(signers),
        allow_embedded_signers: false,
        mime_type: Some("text/plain".into()),
        force_fallback: true,
        ..VerifyFileV2Options::default()
    }
}

#[test]
fn v2_revision_verification_signing_order_and_archive_checks_match_typescript() {
    let issuer = new_key("v2-revision-order-issuer");
    let reviewer = new_key("v2-revision-order-reviewer");
    let algorithms = majik_signature::DEFAULT_SIGNATURE_ALGORITHMS
        .iter()
        .map(|id| (*id).to_string())
        .collect::<Vec<_>>();
    let issuer_trust = MajikSignatureEmbedV2::expected_signer_from_key(&issuer, &algorithms).unwrap();
    let reviewer_trust = MajikSignatureEmbedV2::expected_signer_from_key(&reviewer, &algorithms).unwrap();

    let revision_one = b"contract draft: initial revision";
    let revision_two = b"contract draft: reviewer amendments";

    let first = MajikSignatureEmbedV2::sign_file_detached(
        revision_one,
        &issuer,
        Some(&file_options("2026-12-11T09:00:00.000Z")),
    )
    .unwrap();
    let first_envelope = MajikSignatureEnvelopeV2::from_json(first.envelope).unwrap();

    let second = MajikSignatureEmbedV2::sign_file_detached(
        revision_two,
        &reviewer,
        Some(&SignFileV2Options {
            existing_envelope: Some(EnvelopeInputV2::Envelope(Box::new(first_envelope))),
            ..file_options("2026-12-11T09:05:00.000Z")
        }),
    )
    .unwrap();
    let sidecar = EnvelopeInputV2::Mjksig(second.mjksig.clone());
    let trusted = vec![issuer_trust.clone(), reviewer_trust.clone()];
    let verification_options = verify_options(trusted.clone());

    let verified = MajikSignatureEmbedV2::verify_file_detached(
        revision_two,
        &sidecar,
        Some(&verification_options),
    )
    .unwrap();
    assert!(verified.valid, "{:?}", verified.reason);
    assert!(verified.revision_aware);
    assert!(verified.file_content_valid);
    assert_eq!(verified.results.len(), 2);
    assert_eq!(verified.results.iter().filter(|entry| entry.commitment_only).count(), 1);
    assert_eq!(verified.results.iter().filter(|entry| !entry.commitment_only).count(), 1);
    assert!(verified.results.iter().all(|entry| entry.verification.valid));
    assert!(verified.version_chain_integrity.valid);

    let expected_order = vec![issuer_trust.clone(), reviewer_trust.clone()];
    let order_options = VerifyFileOrderV2Options {
        verification: verification_options.clone(),
        strict: true,
        trusted_tsa_signers: None,
    };
    let in_order = MajikSignatureEmbedV2::verify_detached_order(
        revision_two,
        &sidecar,
        &expected_order,
        Some(&order_options),
    )
    .unwrap();
    assert!(in_order.valid, "{:?}", in_order.reason);
    assert!(in_order.order_respected);
    assert!(in_order.integrity_valid);
    assert!(in_order.file_content_valid);
    assert!(in_order.envelope_signatures_valid);
    assert!(in_order.pending_signers.is_empty());

    let reversed_order = vec![reviewer_trust.clone(), issuer_trust.clone()];
    let out_of_order = MajikSignatureEmbedV2::verify_detached_order(
        revision_two,
        &sidecar,
        &reversed_order,
        Some(&order_options),
    )
    .unwrap();
    assert!(!out_of_order.valid);
    assert!(!out_of_order.order_respected);
    assert_eq!(out_of_order.violations.len(), 1);

    let chain = MajikSignatureEmbedV2::verify_detached_chain(
        revision_two,
        &sidecar,
        Some(&verification_options),
    )
    .unwrap();
    assert!(chain.chain_valid);
    assert!(chain.latest.valid);
    assert_eq!(chain.history.len(), 1);
    assert!(chain.history[0].commitment_only);
    assert!(chain.history[0].verification.valid);

    let archive = MajikSignatureEmbedV2::verify_detached_revisions(
        revision_two,
        &[revision_one.as_slice()],
        &sidecar,
        Some(&VerifyFileRevisionsV2Options {
            verification: verification_options,
        }),
    )
    .unwrap();
    assert_eq!(archive.version, 2);
    assert!(archive.all_valid);
    assert!(archive.is_complete_set);
    assert_eq!(archive.results.len(), 2);
    assert!(archive.results.iter().all(|entry| {
        entry.status == majik_signature::protocol::v2::types::RevisionCheckStatusV2::Verified
    }));
    assert!(archive.results.iter().all(|entry| entry.content_hash.is_some()));
    assert!(archive.results.iter().all(|entry| entry.key_source.as_deref() == Some("caller")));
}

#[test]
fn v2_map_inspection_resolves_paths_and_content_hashes() {
    let key = new_key("v2-map-resolution");
    let content = b"manifest entry with a movable path";
    let signature = majik_signature::protocol::v2::MajikSignatureRecordV2::sign(content, &key, None).unwrap();
    let envelope = MajikSignatureEnvelopeV2::empty().with_signature(&signature).unwrap();
    let map = MajikSignatureMapV2::empty(Some("2026-12-11T10:00:00.000Z".into()))
        .unwrap()
        .with_entry(MjksMapEntryV2 {
            path: "legal/contracts/agreement.txt".into(),
            content_hash: majik_signature::MajikHash::digest(content, HashAlgorithmId::Sha3_512).to_json(),
            size: Some(content.len() as u64),
            mime_type: Some("text/plain".into()),
            envelope: envelope.to_json(),
        })
        .unwrap();

    assert!(map.is_valid());
    assert!(map.has_entry("legal/contracts/agreement.txt").unwrap());
    assert!(map.find_entry("legal/contracts/agreement.txt", content).unwrap().hash_matches == Some(true));
    assert_eq!(map.find_entries_by_hash(content).unwrap().len(), 1);
    let relocated = map.resolve_entry("archive/agreement.txt", content).unwrap();
    assert_eq!(relocated.status, majik_signature::protocol::v2::MjksMapV2ResolveStatus::Relocated);
    assert_eq!(relocated.original_path.as_deref(), Some("legal/contracts/agreement.txt"));
    assert!(map.get_envelope("legal/contracts/agreement.txt").unwrap().is_some());
    assert_eq!(map.get_all_envelopes().unwrap().len(), 1);
    assert_eq!(map.without_entry("legal/contracts/agreement.txt").unwrap().entries().len(), 0);
}
