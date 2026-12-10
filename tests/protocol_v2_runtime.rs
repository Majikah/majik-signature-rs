//! End-to-end tests for the Rust V2 envelope/detached/MJKSMAP foundations.

mod common;

use std::collections::HashMap;

use common::new_key;
use majik_signature::core::hash::{HashAlgorithmId, MajikHash};
use majik_signature::protocol::v2::{
    MajikSignatureEmbedV2, MajikSignatureEnvelopeV2, MajikSignatureMapV2, MjksMapEntryV2, MjksMapV2Input,
};
use majik_signature::DEFAULT_SIGNATURE_ALGORITHMS;

#[test]
fn v2_detached_signature_envelope_and_manifest_integrity_round_trip() {
    let key = new_key("v2-runtime-parity");
    let algorithms: Vec<String> = DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| id.to_string()).collect();
    let expected = MajikSignatureEmbedV2::expected_signer_from_key(&key, &algorithms).unwrap();
    let content = b"V2 detached content with a typed manifest hash";

    let signature = MajikSignatureEmbedV2::sign_detached(
        content,
        &key,
        Some(&majik_signature::SignOptionsV2 { algorithms: Some(algorithms), ..Default::default() }),
    )
    .unwrap();

    let envelope = MajikSignatureEnvelopeV2::empty().with_signature(&signature).unwrap();
    let trusted = HashMap::from([(expected.signer_id.clone(), expected.clone())]);
    let results = envelope.verify_signatures(content, &trusted, None).unwrap();
    assert_eq!(results.len(), 1);
    assert!(results[0].valid);

    // TypeScript-compatible immutable replacement keeps one record for a signer.
    let replaced = envelope.with_signature(&signature).unwrap();
    assert_eq!(envelope.to_json().signatures.len(), 1);
    assert_eq!(replaced.to_json().signatures.len(), 1);
    assert_eq!(replaced.to_json(), envelope.to_json());

    let entry = MjksMapEntryV2 {
        path: r"C:\docs\report.pdf".into(),
        content_hash: MajikHash::digest(content, HashAlgorithmId::Sha256).to_json(),
        size: Some(content.len() as u64),
        mime_type: Some("application/pdf".into()),
        envelope: envelope.to_json(),
    };
    let map =
        MajikSignatureMapV2::empty(Some("2026-12-09T00:00:00Z".into())).unwrap().with_entry(entry).unwrap();

    assert_eq!(map.entries()[0].path, "docs/report.pdf");
    assert!(map.verify_hash().unwrap());

    let resolved = map.resolve("docs\\report.pdf", content).unwrap();
    assert!(resolved.found);
    assert_eq!(resolved.hash_matches, Some(true));

    let wrong = map.resolve("docs/report.pdf", b"tampered").unwrap();
    assert_eq!(wrong.hash_matches, Some(false));

    // The root commitment binds entry data and ordering.
    let mut json = map.to_json();
    json.entries[0].path = "docs/other.pdf".into();
    let supplied_hash = json.hash.clone();
    let result = MajikSignatureMapV2::from_json(MjksMapV2Input {
        version: 2,
        created_at: json.created_at,
        entries: json.entries,
        hash: Some(supplied_hash),
    });
    assert!(result.is_err());
}
