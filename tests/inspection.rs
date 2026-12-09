//! TypeScript-parity regression tests for structural artifact inspection.

mod common;

use common::new_key;
use majik_signature::core::constants::{
    MJKSIG_HEADER_LEN, MJKSIG_MAGIC, MJKSIG_MAGIC_LEN, MJKSMAP_HEADER_LEN, MJKSMAP_MAGIC,
    MJKSMAP_MAGIC_LEN,
};
use majik_signature::core::hash::{bytes_to_base64, hash_content, HashAlgorithmId, MajikHash};
use majik_signature::protocol::v1::envelope::MajikSignatureEnvelope as MajikSignatureEnvelopeV1;
use majik_signature::protocol::v1::mjksmap::MajikSignatureMap as MajikSignatureMapV1;
use majik_signature::protocol::v1::signature::MajikSignature as MajikSignatureV1;
use majik_signature::protocol::v1::types::MjksMapEntry;
use majik_signature::protocol::v2::embed::MajikSignatureEmbedV2;
use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use majik_signature::protocol::v2::mjksmap::{MajikSignatureMapV2, MjksMapEntryV2};
use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
use majik_signature::utils::{
    inspect_majik_artifact, inspect_majik_artifact_json, MajikArtifactEncoding, MajikArtifactKind,
    MajikArtifactValidation,
};
use majik_signature::DEFAULT_SIGNATURE_ALGORITHMS;
use serde_json::{json, Value};

fn expected_signer(key: &majik_key::MajikKey) -> majik_signature::protocol::v2::types::ExpectedSignerV2 {
    let algorithms = DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| (*id).to_string()).collect::<Vec<_>>();
    MajikSignatureEmbedV2::expected_signer_from_key(key, &algorithms).unwrap()
}

fn container(magic: &[u8], version: u8, payload: &[u8]) -> Vec<u8> {
    let payload_len = u32::try_from(payload.len()).expect("test payload length fits u32");
    let mut bytes = Vec::with_capacity(magic.len() + 6 + payload.len());
    bytes.extend_from_slice(magic);
    bytes.push(version);
    bytes.push(0);
    bytes.extend_from_slice(&payload_len.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

fn assert_valid_json_model(value: &Value, kind: MajikArtifactKind, schema: u8) {
    let result = inspect_majik_artifact_json(value, true);
    assert_eq!(result.kind, kind);
    assert_eq!(result.schema_version, Some(schema));
    assert_eq!(result.encoding, MajikArtifactEncoding::Object);
    assert_eq!(result.validation, MajikArtifactValidation::Valid);
    assert!(result.supported);
    assert!(result.error.is_none());
}

#[test]
fn inspects_and_validates_v1_and_v2_signature_and_envelope_json_models() {
    let key = new_key("inspection-signatures");
    let content = b"inspect V1 and V2 signature JSON models";

    let legacy = MajikSignatureV1::sign(content, &key, None).unwrap();
    let legacy_json = serde_json::to_value(legacy.to_json()).unwrap();
    assert_valid_json_model(&legacy_json, MajikArtifactKind::Signature, 1);

    let modern = MajikSignatureRecordV2::sign(content, &key, None).unwrap();
    let modern_json = serde_json::to_value(modern.to_json()).unwrap();
    assert_valid_json_model(&modern_json, MajikArtifactKind::Signature, 2);

    let legacy_envelope = MajikSignatureEnvelopeV1::empty()
        .with_signature(legacy.to_json())
        .unwrap();
    let legacy_envelope_json = serde_json::to_value(legacy_envelope.to_json()).unwrap();
    assert_valid_json_model(&legacy_envelope_json, MajikArtifactKind::Envelope, 1);

    let modern_envelope = MajikSignatureEnvelopeV2::empty()
        .with_signature(&modern)
        .unwrap();
    let modern_envelope_json = serde_json::to_value(modern_envelope.to_json()).unwrap();
    assert_valid_json_model(&modern_envelope_json, MajikArtifactKind::Envelope, 2);

    // Inspection is structural only. It must not silently promote embedded
    // public keys into a trusted signer identity or claim cryptographic trust.
    assert!(legacy.extract_public_keys().is_ok());
    assert_eq!(
        inspect_majik_artifact_json(&modern_json, true).validation,
        MajikArtifactValidation::Valid
    );
}

#[test]
fn inspects_v1_and_v2_mjksmap_json_with_separate_logical_schema_versions() {
    let key = new_key("inspection-maps");
    let content = b"inspect MJKSMAP JSON models";
    let legacy = MajikSignatureV1::sign(content, &key, None).unwrap();
    let legacy_envelope = MajikSignatureEnvelopeV1::empty()
        .with_signature(legacy.to_json())
        .unwrap();

    let legacy_map = MajikSignatureMapV1::empty()
        .with_entry(MjksMapEntry {
            path: "legacy/inspect.txt".into(),
            content_hash: bytes_to_base64(&hash_content(content)),
            size: Some(content.len() as u64),
            mime_type: Some("text/plain".into()),
            envelope: legacy_envelope.to_json(),
        })
        .unwrap();
    let legacy_json = serde_json::to_value(legacy_map.to_json()).unwrap();
    assert_valid_json_model(&legacy_json, MajikArtifactKind::Mjksmap, 1);

    let modern = MajikSignatureRecordV2::sign(content, &key, None).unwrap();
    let modern_envelope = MajikSignatureEnvelopeV2::empty()
        .with_signature(&modern)
        .unwrap();
    let modern_map = MajikSignatureMapV2::empty(Some("2026-12-08T12:00:00.000Z".into()))
        .unwrap()
        .with_entry(MjksMapEntryV2 {
            path: "modern/inspect.txt".into(),
            content_hash: MajikHash::digest(content, HashAlgorithmId::Sha3_512).to_json(),
            size: Some(content.len() as u64),
            mime_type: Some("text/plain".into()),
            envelope: modern_envelope.to_json(),
        })
        .unwrap();
    assert!(modern_map.verify_hash().unwrap());

    let modern_json = serde_json::to_value(modern_map.to_json()).unwrap();
    assert_valid_json_model(&modern_json, MajikArtifactKind::Mjksmap, 2);
}

#[test]
fn inspects_v1_and_v2_binary_containers_without_confusing_container_and_schema_versions() {
    let key = new_key("inspection-binary-containers");
    let content = b"inspect MJKSIG and MJKSMAP containers";

    let legacy_signature = MajikSignatureV1::sign(content, &key, None).unwrap();
    let legacy_envelope = MajikSignatureEnvelopeV1::empty()
        .with_signature(legacy_signature.to_json())
        .unwrap();
    let v1_mjksig = legacy_envelope.to_mjksig_bytes().unwrap();

    let modern_signature = MajikSignatureRecordV2::sign(content, &key, None).unwrap();
    let modern_envelope = MajikSignatureEnvelopeV2::empty()
        .with_signature(&modern_signature)
        .unwrap();
    let v2_mjksig = modern_envelope.to_mjksig_bytes().unwrap();

    let legacy_map = MajikSignatureMapV1::empty()
        .with_entry(MjksMapEntry {
            path: "legacy/file.txt".into(),
            content_hash: bytes_to_base64(&hash_content(content)),
            size: Some(content.len() as u64),
            mime_type: Some("text/plain".into()),
            envelope: legacy_envelope.to_json(),
        })
        .unwrap();
    let v1_mjksmap = legacy_map.to_mjksmap_bytes();

    let modern_map = MajikSignatureMapV2::empty(Some("2026-12-08T12:00:00.000Z".into()))
        .unwrap()
        .with_entry(MjksMapEntryV2 {
            path: "modern/file.txt".into(),
            content_hash: MajikHash::digest(content, HashAlgorithmId::Sha3_512).to_json(),
            size: Some(content.len() as u64),
            mime_type: Some("text/plain".into()),
            envelope: modern_envelope.to_json(),
        })
        .unwrap();
    let v2_mjksmap = modern_map.to_mjksmap_bytes().unwrap();

    for bytes in [&v1_mjksig, &v2_mjksig] {
        let header_only = inspect_majik_artifact(bytes, false);
        assert_eq!(header_only.kind, MajikArtifactKind::Mjksig);
        assert_eq!(header_only.encoding, MajikArtifactEncoding::Cbor);
        assert_eq!(header_only.container_version, Some(2));
        assert_eq!(header_only.validation, MajikArtifactValidation::NotRequested);
        assert!(header_only.supported);
    }
    assert_eq!(
        inspect_majik_artifact(&v1_mjksig, true).schema_version,
        Some(1)
    );
    assert_eq!(
        inspect_majik_artifact(&v2_mjksig, true).schema_version,
        Some(2)
    );
    assert_eq!(
        inspect_majik_artifact(&v1_mjksig, true).validation,
        MajikArtifactValidation::Valid
    );
    assert_eq!(
        inspect_majik_artifact(&v2_mjksig, true).validation,
        MajikArtifactValidation::Valid
    );

    for bytes in [&v1_mjksmap, &v2_mjksmap] {
        let header_only = inspect_majik_artifact(bytes, false);
        assert_eq!(header_only.kind, MajikArtifactKind::Mjksmap);
        assert_eq!(header_only.encoding, MajikArtifactEncoding::Cbor);
        assert_eq!(header_only.container_version, Some(2));
        assert_eq!(header_only.validation, MajikArtifactValidation::NotRequested);
        assert!(header_only.supported);
    }
    assert_eq!(
        inspect_majik_artifact(&v1_mjksmap, true).schema_version,
        Some(1)
    );
    assert_eq!(
        inspect_majik_artifact(&v2_mjksmap, true).schema_version,
        Some(2)
    );
    assert_eq!(
        inspect_majik_artifact(&v1_mjksmap, true).validation,
        MajikArtifactValidation::Valid
    );
    assert_eq!(
        inspect_majik_artifact(&v2_mjksmap, true).validation,
        MajikArtifactValidation::Valid
    );
}

#[test]
fn rejects_unknown_unsupported_malformed_and_truncated_inspection_inputs() {
    let unknown_bytes = inspect_majik_artifact(b"not a Majik container", true);
    assert_eq!(unknown_bytes.kind, MajikArtifactKind::Unknown);
    assert!(!unknown_bytes.supported);
    assert_eq!(unknown_bytes.validation, MajikArtifactValidation::Invalid);

    let unsupported_container = container(&MJKSIG_MAGIC, 99, b"x");
    let unsupported = inspect_majik_artifact(&unsupported_container, false);
    assert_eq!(unsupported.kind, MajikArtifactKind::Mjksig);
    assert_eq!(unsupported.container_version, Some(99));
    assert_eq!(unsupported.encoding, MajikArtifactEncoding::Unknown);
    assert!(!unsupported.supported);
    assert_eq!(unsupported.validation, MajikArtifactValidation::Invalid);

    let mut bad_reserved = container(&MJKSMAP_MAGIC, 2, b"x");
    bad_reserved[MJKSMAP_MAGIC_LEN + 1] = 1;
    assert_eq!(
        inspect_majik_artifact(&bad_reserved, false).validation,
        MajikArtifactValidation::Invalid
    );

    let mut bad_length = container(&MJKSIG_MAGIC, 2, b"x");
    let length_offset = MJKSIG_MAGIC_LEN + 2;
    bad_length[length_offset..length_offset + 4].copy_from_slice(&2_u32.to_be_bytes());
    assert_eq!(
        inspect_majik_artifact(&bad_length, false).validation,
        MajikArtifactValidation::Invalid
    );

    let truncated_signature = vec![0_u8; MJKSIG_HEADER_LEN - 1];
    assert_eq!(
        inspect_majik_artifact(&truncated_signature, true).kind,
        MajikArtifactKind::Unknown
    );
    let truncated_map = container(&MJKSMAP_MAGIC, 2, b"x");
    assert_eq!(
        inspect_majik_artifact(&truncated_map[..MJKSMAP_HEADER_LEN - 1], true).validation,
        MajikArtifactValidation::Invalid
    );

    let unknown_json = inspect_majik_artifact_json(&json!({"version": 2, "unrelated": true}), true);
    assert_eq!(unknown_json.kind, MajikArtifactKind::Unknown);
    assert!(!unknown_json.supported);
    assert_eq!(unknown_json.validation, MajikArtifactValidation::Invalid);

    let unsupported_json = inspect_majik_artifact_json(
        &json!({"version": 99, "signerId": "x", "keys": [], "signatures": []}),
        true,
    );
    assert_eq!(unsupported_json.kind, MajikArtifactKind::Signature);
    assert_eq!(unsupported_json.schema_version, Some(99));
    assert!(!unsupported_json.supported);
    assert_eq!(unsupported_json.validation, MajikArtifactValidation::Invalid);

    let malformed_json = inspect_majik_artifact_json(
        &json!({"version": 2, "signerId": "x", "keys": [], "signatures": []}),
        true,
    );
    assert_eq!(malformed_json.kind, MajikArtifactKind::Signature);
    assert_eq!(malformed_json.validation, MajikArtifactValidation::Invalid);
    assert!(!malformed_json.supported);
}
