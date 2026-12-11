//! TypeScript-parity regression tests for structural artifact inspection.

mod common;

use common::new_key;
use majik_signature::core::constants::{
    MAX_ENVELOPE_BYTES, MAX_MJKSMAP_BYTES, MJKSIG_HEADER_LEN, MJKSIG_MAGIC, MJKSIG_MAGIC_LEN,
    MJKSMAP_HEADER_LEN, MJKSMAP_MAGIC, MJKSMAP_MAGIC_LEN,
};
use majik_signature::core::hash::{bytes_to_base64, hash_content, HashAlgorithmId, MajikHash};
use majik_signature::protocol::v1::envelope::MajikSignatureEnvelope as MajikSignatureEnvelopeV1;
use majik_signature::protocol::v1::mjksmap::MajikSignatureMap as MajikSignatureMapV1;
use majik_signature::protocol::v1::signature::MajikSignature as MajikSignatureV1;
use majik_signature::protocol::v1::types::MjksMapEntry;
use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use majik_signature::protocol::v2::mjksmap::{MajikSignatureMapV2, MjksMapEntryV2};
use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
use majik_signature::utils::{
    inspect_majik_artifact, inspect_majik_artifact_input, inspect_majik_artifact_json,
    inspect_majik_artifact_json_str, MajikArtifactEncoding, MajikArtifactInput, MajikArtifactKind,
    MajikArtifactValidation,
};
use serde_json::{json, Value};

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
    assert_eq!(result.schema_version, Some(f64::from(schema)));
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

    let legacy_envelope = MajikSignatureEnvelopeV1::empty().with_signature(legacy.to_json()).unwrap();
    let legacy_envelope_json = serde_json::to_value(legacy_envelope.to_json()).unwrap();
    assert_valid_json_model(&legacy_envelope_json, MajikArtifactKind::Envelope, 1);

    let modern_envelope = MajikSignatureEnvelopeV2::empty().with_signature(&modern).unwrap();
    let modern_envelope_json = serde_json::to_value(modern_envelope.to_json()).unwrap();
    assert_valid_json_model(&modern_envelope_json, MajikArtifactKind::Envelope, 2);

    // Structural validation is deliberately separate from cryptographic
    // verification and does not establish signer trust.
    assert_eq!(inspect_majik_artifact_json(&modern_json, true).validation, MajikArtifactValidation::Valid);
}

#[test]
fn inspects_v1_and_v2_mjksmap_json_with_separate_logical_schema_versions() {
    let key = new_key("inspection-maps");
    let content = b"inspect MJKSMAP JSON models";
    let legacy = MajikSignatureV1::sign(content, &key, None).unwrap();
    let legacy_envelope = MajikSignatureEnvelopeV1::empty().with_signature(legacy.to_json()).unwrap();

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
    let modern_envelope = MajikSignatureEnvelopeV2::empty().with_signature(&modern).unwrap();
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
    let legacy_envelope =
        MajikSignatureEnvelopeV1::empty().with_signature(legacy_signature.to_json()).unwrap();
    let v1_mjksig = legacy_envelope.to_mjksig_bytes().unwrap();

    let modern_signature = MajikSignatureRecordV2::sign(content, &key, None).unwrap();
    let modern_envelope = MajikSignatureEnvelopeV2::empty().with_signature(&modern_signature).unwrap();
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
    assert_eq!(inspect_majik_artifact(&v1_mjksig, true).schema_version, Some(1.0));
    assert_eq!(inspect_majik_artifact(&v2_mjksig, true).schema_version, Some(2.0));
    assert_eq!(inspect_majik_artifact(&v1_mjksig, true).validation, MajikArtifactValidation::Valid);
    assert_eq!(inspect_majik_artifact(&v2_mjksig, true).validation, MajikArtifactValidation::Valid);

    for bytes in [&v1_mjksmap, &v2_mjksmap] {
        let header_only = inspect_majik_artifact(bytes, false);
        assert_eq!(header_only.kind, MajikArtifactKind::Mjksmap);
        assert_eq!(header_only.encoding, MajikArtifactEncoding::Cbor);
        assert_eq!(header_only.container_version, Some(2));
        assert_eq!(header_only.validation, MajikArtifactValidation::NotRequested);
        assert!(header_only.supported);
    }
    assert_eq!(inspect_majik_artifact(&v1_mjksmap, true).schema_version, Some(1.0));
    assert_eq!(inspect_majik_artifact(&v2_mjksmap, true).schema_version, Some(2.0));
    assert_eq!(inspect_majik_artifact(&v1_mjksmap, true).validation, MajikArtifactValidation::Valid);
    assert_eq!(inspect_majik_artifact(&v2_mjksmap, true).validation, MajikArtifactValidation::Valid);
}

#[test]
fn inspects_json_text_with_json_encoding_and_structural_validation() {
    let key = new_key("inspection-json-text");
    let content = b"inspect serialized JSON rather than a parsed object";

    let v1 = MajikSignatureV1::sign(content, &key, None).unwrap();
    let v2 = MajikSignatureRecordV2::sign(content, &key, None).unwrap();
    let v1_text = serde_json::to_string(&v1.to_json()).unwrap();
    let v2_text = serde_json::to_string(&v2.to_json()).unwrap();

    let v1_header = inspect_majik_artifact_json_str(&v1_text, false);
    assert_eq!(v1_header.kind, MajikArtifactKind::Signature);
    assert_eq!(v1_header.schema_version, Some(1.0));
    assert_eq!(v1_header.encoding, MajikArtifactEncoding::Json);
    assert_eq!(v1_header.validation, MajikArtifactValidation::NotRequested);
    assert!(v1_header.supported);

    let v1_validated = inspect_majik_artifact_json_str(&v1_text, true);
    assert_eq!(v1_validated.validation, MajikArtifactValidation::Valid);
    assert_eq!(v1_validated.encoding, MajikArtifactEncoding::Json);

    let v2_validated = inspect_majik_artifact_json_str(&v2_text, true);
    assert_eq!(v2_validated.kind, MajikArtifactKind::Signature);
    assert_eq!(v2_validated.schema_version, Some(2.0));
    assert_eq!(v2_validated.validation, MajikArtifactValidation::Valid);
    assert_eq!(v2_validated.encoding, MajikArtifactEncoding::Json);

    let malformed = inspect_majik_artifact_json_str("{\"version\":", false);
    assert_eq!(malformed.kind, MajikArtifactKind::Unknown);
    assert_eq!(malformed.encoding, MajikArtifactEncoding::Json);
    assert_eq!(malformed.validation, MajikArtifactValidation::Invalid);
    assert!(!malformed.supported);
    assert!(malformed.error.is_some());

    let non_object = inspect_majik_artifact_json_str("[]", true);
    assert_eq!(non_object.kind, MajikArtifactKind::Unknown);
    assert_eq!(non_object.encoding, MajikArtifactEncoding::Json);
    assert_eq!(non_object.validation, MajikArtifactValidation::Invalid);
    assert_eq!(non_object.error.as_deref(), Some("JSON root must be an object"));
}

#[test]
fn unified_inspector_accepts_all_typed_v1_and_v2_models() {
    let key = new_key("inspection-typed-inputs");
    let content = b"inspect typed V1/V2 model inputs";

    let v1_signature = MajikSignatureV1::sign(content, &key, None).unwrap();
    let v2_signature = MajikSignatureRecordV2::sign(content, &key, None).unwrap();
    let v1_envelope = MajikSignatureEnvelopeV1::empty().with_signature(v1_signature.to_json()).unwrap();
    let v2_envelope = MajikSignatureEnvelopeV2::empty().with_signature(&v2_signature).unwrap();

    let v1_map = MajikSignatureMapV1::empty()
        .with_entry(MjksMapEntry {
            path: "typed-v1.txt".into(),
            content_hash: bytes_to_base64(&hash_content(content)),
            size: Some(content.len() as u64),
            mime_type: Some("text/plain".into()),
            envelope: v1_envelope.to_json(),
        })
        .unwrap();
    let v2_map = MajikSignatureMapV2::empty(Some("2026-12-11T12:00:00.000Z".into()))
        .unwrap()
        .with_entry(MjksMapEntryV2 {
            path: "typed-v2.txt".into(),
            content_hash: MajikHash::digest(content, HashAlgorithmId::Sha3_512).to_json(),
            size: Some(content.len() as u64),
            mime_type: Some("text/plain".into()),
            envelope: v2_envelope.to_json(),
        })
        .unwrap();
    assert!(v2_map.verify_hash().unwrap());

    let cases = [
        (MajikArtifactInput::SignatureV1(&v1_signature), MajikArtifactKind::Signature, 1),
        (MajikArtifactInput::SignatureV2(&v2_signature), MajikArtifactKind::Signature, 2),
        (MajikArtifactInput::EnvelopeV1(&v1_envelope), MajikArtifactKind::Envelope, 1),
        (MajikArtifactInput::EnvelopeV2(&v2_envelope), MajikArtifactKind::Envelope, 2),
        (MajikArtifactInput::MjksmapV1(&v1_map), MajikArtifactKind::Mjksmap, 1),
        (MajikArtifactInput::MjksmapV2(&v2_map), MajikArtifactKind::Mjksmap, 2),
    ];

    for (input, expected_kind, expected_version) in cases {
        let header = inspect_majik_artifact_input(input, false);
        assert_eq!(header.kind, expected_kind);
        assert_eq!(header.schema_version, Some(f64::from(expected_version)));
        assert_eq!(header.encoding, MajikArtifactEncoding::Object);
        assert_eq!(header.validation, MajikArtifactValidation::NotRequested);
        assert!(header.supported);
        assert!(header.size > 0);
        assert!(header.error.is_none());
    }

    let validated = [
        inspect_majik_artifact_input(MajikArtifactInput::SignatureV1(&v1_signature), true),
        inspect_majik_artifact_input(MajikArtifactInput::SignatureV2(&v2_signature), true),
        inspect_majik_artifact_input(MajikArtifactInput::EnvelopeV1(&v1_envelope), true),
        inspect_majik_artifact_input(MajikArtifactInput::EnvelopeV2(&v2_envelope), true),
        inspect_majik_artifact_input(MajikArtifactInput::MjksmapV1(&v1_map), true),
        inspect_majik_artifact_input(MajikArtifactInput::MjksmapV2(&v2_map), true),
    ];
    for result in validated {
        assert!(result.supported, "typed model: {:?}", result.error);
        assert_eq!(result.validation, MajikArtifactValidation::Valid);
        assert!(result.error.is_none());
    }
}

#[test]
fn unified_inspector_dispatches_json_text_and_binary_inputs() {
    let unknown_json = json!({"version": 2, "unrelated": true});
    let object = inspect_majik_artifact_input(MajikArtifactInput::Json(&unknown_json), true);
    assert_eq!(object.kind, MajikArtifactKind::Unknown);
    assert_eq!(object.validation, MajikArtifactValidation::Invalid);

    let text = inspect_majik_artifact_input(MajikArtifactInput::JsonText("[]"), true);
    assert_eq!(text.encoding, MajikArtifactEncoding::Json);
    assert_eq!(text.error.as_deref(), Some("JSON root must be an object"));

    let binary = inspect_majik_artifact_input(MajikArtifactInput::Binary(b"not a container"), false);
    assert_eq!(binary.kind, MajikArtifactKind::Unknown);
    assert_eq!(binary.validation, MajikArtifactValidation::NotRequested);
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
    assert_eq!(inspect_majik_artifact(&bad_reserved, false).validation, MajikArtifactValidation::Invalid);

    let mut bad_length = container(&MJKSIG_MAGIC, 2, b"x");
    let length_offset = MJKSIG_MAGIC_LEN + 2;
    bad_length[length_offset..length_offset + 4].copy_from_slice(&2_u32.to_be_bytes());
    assert_eq!(inspect_majik_artifact(&bad_length, false).validation, MajikArtifactValidation::Invalid);

    // Reject protocol-specific declared payload limits without allocating the
    // over-limit payload itself.
    let mut oversized_signature = container(&MJKSIG_MAGIC, 2, b"x");
    oversized_signature[length_offset..length_offset + 4]
        .copy_from_slice(&u32::try_from(MAX_ENVELOPE_BYTES + 1).unwrap().to_be_bytes());
    let signature_limit = inspect_majik_artifact(&oversized_signature, false);
    assert_eq!(signature_limit.kind, MajikArtifactKind::Mjksig);
    assert!(!signature_limit.supported);
    assert_eq!(signature_limit.validation, MajikArtifactValidation::Invalid);

    let mut oversized_map = container(&MJKSMAP_MAGIC, 2, b"x");
    let map_length_offset = MJKSMAP_MAGIC_LEN + 2;
    oversized_map[map_length_offset..map_length_offset + 4]
        .copy_from_slice(&u32::try_from(MAX_MJKSMAP_BYTES + 1).unwrap().to_be_bytes());
    let map_limit = inspect_majik_artifact(&oversized_map, false);
    assert_eq!(map_limit.kind, MajikArtifactKind::Mjksmap);
    assert!(!map_limit.supported);
    assert_eq!(map_limit.validation, MajikArtifactValidation::Invalid);

    let truncated_signature = vec![0_u8; MJKSIG_HEADER_LEN - 1];
    assert_eq!(inspect_majik_artifact(&truncated_signature, true).kind, MajikArtifactKind::Unknown);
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
    assert_eq!(unsupported_json.schema_version, Some(99.0));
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

#[test]
fn preserves_javascript_number_semantics_for_schema_versions() {
    let cases = [(json!(300), 300.0), (json!(-1), -1.0), (json!(1.5), 1.5)];
    for (version, expected) in cases {
        let input = json!({
            "version": version,
            "signerId": "unsupported-schema-version",
            "edSignature": "not-a-signature"
        });
        let result = inspect_majik_artifact_json(&input, false);
        assert_eq!(result.kind, MajikArtifactKind::Signature);
        assert_eq!(result.schema_version, Some(expected));
        assert!(!result.supported);
        assert_eq!(result.validation, MajikArtifactValidation::NotRequested);
    }

    let key = new_key("inspection-integral-float-version");
    let signature =
        MajikSignatureV1::sign(b"JavaScript parses 1 and 1.0 as the same Number", &key, None).unwrap();
    let mut legacy_json = serde_json::to_value(signature.to_json()).unwrap();
    legacy_json["version"] = json!(1.0);
    let result = inspect_majik_artifact_json(&legacy_json, true);
    assert_eq!(result.schema_version, Some(1.0));
    assert!(result.supported);
    assert_eq!(result.validation, MajikArtifactValidation::Valid);
}
