use majik_signature::core::hash::{HashAlgorithmId, MajikHash};
use majik_signature::protocol::v3::revisions::{
    build_revision_descriptor_payload_v3, RevisionChainV3, RevisionDescriptorV3,
};

fn fingerprint(byte: u8) -> String {
    majik_signature::bytes_to_base64(&[byte; 32])
}

#[test]
fn revision_descriptor_is_deterministic_and_binds_all_fields() {
    let content = MajikHash::digest(b"revision content", HashAlgorithmId::Sha256);
    let payload = build_revision_descriptor_payload_v3(
        "file-001",
        1,
        None,
        &content,
        &fingerprint(0x11),
        "2027-01-02T00:00:00.000Z",
    )
    .unwrap();
    assert!(payload.starts_with(b"majikah-revision-chain-v3:"));
    assert_eq!(
        payload,
        build_revision_descriptor_payload_v3(
            "file-001",
            1,
            None,
            &content,
            &fingerprint(0x11),
            "2027-01-02T00:00:00.000Z"
        )
        .unwrap()
    );
    assert_ne!(
        payload,
        build_revision_descriptor_payload_v3(
            "file-002",
            1,
            None,
            &content,
            &fingerprint(0x11),
            "2027-01-02T00:00:00.000Z"
        )
        .unwrap()
    );
}

#[test]
fn revision_chain_requires_contiguous_numbering_and_predecessor_hashes() {
    let content_hash = MajikHash::digest(b"r1", HashAlgorithmId::Sha256);
    let signer_id = fingerprint(0x11);
    let descriptor = RevisionDescriptorV3 {
        file_id: "file-001".into(),
        revision_number: 1,
        previous_revision_hash: None,
        content_hash: content_hash.to_json(),
        signer_id: signer_id.clone(),
        timestamp: "2027-01-02T00:00:00.000Z".into(),
        signature: serde_json::from_value(serde_json::json!({
            "version":3,"payloadVersion":3,"signerId":signer_id,
            "keys":[{"id":"classic:ed25519","publicKey":fingerprint(0x22)}],
            "contentHash":content_hash.to_json(),
            "timestamp":"2027-01-02T00:00:00.000Z",
            "signatures":[{"alg":"classic:ed25519","signature":fingerprint(0x33)}],
            "policyHash":MajikHash::digest(b"policy",HashAlgorithmId::Sha256).to_json(),
            "versionChainHash":MajikHash::digest(b"descriptor",HashAlgorithmId::Sha256).to_json()
        }))
        .unwrap(),
        commitment_algorithm: HashAlgorithmId::Sha256.as_str().into(),
    };
    assert!(RevisionChainV3::new("file-001".into(), vec![descriptor.clone()]).is_err());

    let valid_payload = build_revision_descriptor_payload_v3(
        &descriptor.file_id,
        descriptor.revision_number,
        None,
        &content_hash,
        &descriptor.signer_id,
        &descriptor.timestamp,
    )
    .unwrap();
    let mut valid = descriptor;
    valid.signature.version_chain_hash =
        Some(MajikHash::digest(&valid_payload, HashAlgorithmId::Sha256).to_json());
    assert!(RevisionChainV3::new("file-001".into(), vec![valid.clone()]).is_ok());

    let mut skipped = valid;
    skipped.revision_number = 2;
    assert!(RevisionChainV3::new("file-001".into(), vec![skipped]).is_err());
}
