//! V1-to-V2 migration must preserve historical signed payload semantics.

mod common;

use common::new_key;
use majik_signature::core::constants::{
    MJKSIG_HEADER_LEN, MJKSIG_JSON_VERSION, MJKSIG_MAGIC, MJKSIG_MAGIC_LEN, MJKSMAP_HEADER_LEN,
    MJKSMAP_JSON_VERSION, MJKSMAP_MAGIC, MJKSMAP_MAGIC_LEN,
};
use majik_signature::core::hash::{base64_to_bytes, bytes_to_base64, hash_content, HashAlgorithmId};
use majik_signature::protocol::v1::envelope::MajikSignatureEnvelope as MajikSignatureEnvelopeV1;
use majik_signature::protocol::v1::mjksmap::MajikSignatureMap as MajikSignatureMapV1;
use majik_signature::protocol::v1::signature::MajikSignature as MajikSignatureV1;
use majik_signature::protocol::v1::types::{MajikTsaIdentity, MjksMapEntry, TsaDigestScope};
use majik_signature::protocol::v2::embed::MajikSignatureEmbedV2;
use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use majik_signature::protocol::v2::mjksmap::MajikSignatureMapV2;
use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
use majik_signature::protocol::v2::types::SignOptionsV2;
use majik_signature::utils::{
    migrate_envelope_v1_to_v2, migrate_mjksig_v1_to_v2, migrate_mjksmap_v1_to_v2, migrate_signature_v1_to_v2,
    reencode_mjksig_to_cbor, reencode_mjksmap_to_cbor,
};
use majik_signature::DEFAULT_SIGNATURE_ALGORITHMS;

fn expected_signer(key: &majik_key::MajikKey) -> majik_signature::protocol::v2::types::ExpectedSignerV2 {
    let algorithms = DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| (*id).to_string()).collect::<Vec<_>>();
    MajikSignatureEmbedV2::expected_signer_from_key(key, &algorithms).unwrap()
}

fn legacy_container(magic: &[u8], version: u8, payload: &[u8]) -> Vec<u8> {
    let payload_len = u32::try_from(payload.len()).expect("test payload length fits u32");
    let mut bytes = Vec::with_capacity(magic.len() + 6 + payload.len());
    bytes.extend_from_slice(magic);
    bytes.push(version);
    bytes.push(0);
    bytes.extend_from_slice(&payload_len.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

#[test]
fn migration_preserves_v1_signature_payload_and_verification() {
    let key = new_key("migration-signature");
    let content = b"historical V1 payload must remain verifiable after migration";
    let legacy = MajikSignatureV1::sign(content, &key, None).unwrap();
    let legacy_json = legacy.to_json();
    let legacy_public_keys = legacy.extract_public_keys().unwrap();

    let original = MajikSignatureV1::verify(content, &legacy, &legacy_public_keys, None).unwrap();
    assert!(original.valid, "original V1 signature: {:?}", original.reason);

    let migrated = migrate_signature_v1_to_v2(&legacy_json).unwrap();
    let migrated_json = migrated.to_json();
    assert_eq!(migrated_json.version, 2);
    assert_eq!(migrated_json.payload_version, 1);
    assert_eq!(migrated_json.signer_id, legacy_json.signer_id);
    assert_eq!(migrated_json.timestamp, legacy_json.timestamp);
    let migrated_ed25519 = migrated_json
        .signatures
        .iter()
        .find(|entry| entry.alg == "classic:ed25519")
        .expect("migrated V1 record must retain its Ed25519 signature");
    assert_eq!(
        migrated_ed25519.signature, legacy_json.ed_signature,
        "migration must preserve the original Ed25519 signature bytes",
    );
    assert_eq!(migrated_json.content_hash.alg, "hash:sha-256");
    assert_eq!(
        migrated_json.content_hash.hash,
        hex::encode(hash_content(content)),
        "migration must normalize, not replace, the original SHA-256 digest",
    );

    let migrated_verification = migrated.verify(content, &expected_signer(&key), None).unwrap();
    assert!(
        migrated_verification.valid,
        "migrated V1 payload must verify via the V2 compatibility path: {:?}",
        migrated_verification.reason
    );

    let tampered = migrated.verify(b"tampered historical payload", &expected_signer(&key), None).unwrap();
    assert!(!tampered.valid, "migration must not make changed content verify");
}

#[test]
fn migration_preserves_signed_envelope_and_nested_mjksmap_records() {
    let key = new_key("migration-containers");
    let content = b"signed V1 content inside migrated containers";
    let signature = MajikSignatureV1::sign(content, &key, None).unwrap();
    let legacy_envelope = MajikSignatureEnvelopeV1::empty().with_signature(signature.to_json()).unwrap();

    let migrated_envelope = migrate_envelope_v1_to_v2(&legacy_envelope.to_json()).unwrap();
    assert_eq!(migrated_envelope.to_json().version, 2);
    assert_eq!(migrated_envelope.signatures().len(), 1);
    assert_eq!(migrated_envelope.signatures()[0].to_json().payload_version, 1);
    let migrated_record = migrated_envelope.signatures()[0].clone();
    let verified = migrated_record.verify(content, &expected_signer(&key), None).unwrap();
    assert!(verified.valid, "migrated envelope signature: {:?}", verified.reason);

    let legacy_mjksig = legacy_envelope.to_mjksig_bytes().unwrap();
    let migrated_mjksig = migrate_mjksig_v1_to_v2(&legacy_mjksig).unwrap();
    let parsed_mjksig = MajikSignatureEnvelopeV2::from_mjksig(&migrated_mjksig).unwrap();
    assert_eq!(parsed_mjksig.to_json().version, 2);
    assert_eq!(parsed_mjksig.signatures().len(), 1);
    assert_eq!(parsed_mjksig.signatures()[0].to_json().payload_version, 1);
    assert!(
        parsed_mjksig.signatures()[0].verify(content, &expected_signer(&key), None).unwrap().valid,
        "migrated .mjksig must preserve its signed V1 payload"
    );

    let legacy_map = MajikSignatureMapV1::empty()
        .with_entry(MjksMapEntry {
            path: "archive/contract.txt".into(),
            content_hash: bytes_to_base64(&hash_content(content)),
            size: Some(content.len() as u64),
            mime_type: Some("text/plain".into()),
            envelope: legacy_envelope.to_json(),
        })
        .unwrap();
    let migrated_map_bytes = migrate_mjksmap_v1_to_v2(&legacy_map.to_mjksmap_bytes()).unwrap();
    let migrated_map = MajikSignatureMapV2::from_mjksmap(&migrated_map_bytes).unwrap();
    assert_eq!(migrated_map.to_json().version, 2);
    assert_eq!(migrated_map.entries().len(), 1);
    assert_eq!(migrated_map.entries()[0].path, "archive/contract.txt");
    assert!(migrated_map.verify_hash().unwrap());

    let nested = &migrated_map.entries()[0].envelope.signatures[0];
    assert_eq!(nested.payload_version, 1);
    let nested_record = MajikSignatureRecordV2::from_json(nested.clone()).unwrap();
    let nested_verified = nested_record.verify(content, &expected_signer(&key), None).unwrap();
    assert!(nested_verified.valid, "nested migrated signature: {:?}", nested_verified.reason);
}

#[test]
fn legacy_json_container_reencoding_preserves_logical_v1_models() {
    let key = new_key("migration-json-reencode");
    let content = b"legacy JSON container payload";
    let signature = MajikSignatureV1::sign(content, &key, None).unwrap();
    let envelope = MajikSignatureEnvelopeV1::empty().with_signature(signature.to_json()).unwrap();

    let legacy_signature_bytes =
        legacy_container(&MJKSIG_MAGIC, MJKSIG_JSON_VERSION, envelope.to_json_string().as_bytes());
    let reencoded_signature = reencode_mjksig_to_cbor(&legacy_signature_bytes).unwrap();
    assert_eq!(reencoded_signature.source_container_version, MJKSIG_JSON_VERSION);
    assert_eq!(reencoded_signature.logical_schema_version, 1);
    assert_eq!(reencoded_signature.bytes[MJKSIG_MAGIC_LEN], 2);
    let decoded_signature = MajikSignatureEnvelopeV1::from_mjksig(&reencoded_signature.bytes).unwrap();
    assert_eq!(decoded_signature.to_json(), envelope.to_json());
    assert_eq!(decoded_signature.signatures()[0], envelope.signatures()[0]);

    let map = MajikSignatureMapV1::empty()
        .with_entry(MjksMapEntry {
            path: "legacy/file.txt".into(),
            content_hash: bytes_to_base64(&hash_content(content)),
            size: Some(content.len() as u64),
            mime_type: Some("text/plain".into()),
            envelope: envelope.to_json(),
        })
        .unwrap();
    let legacy_map_json = serde_json::to_vec(&map.to_json()).unwrap();
    let legacy_map_bytes = legacy_container(&MJKSMAP_MAGIC, MJKSMAP_JSON_VERSION, &legacy_map_json);
    let reencoded_map = reencode_mjksmap_to_cbor(&legacy_map_bytes).unwrap();
    assert_eq!(reencoded_map.source_container_version, MJKSMAP_JSON_VERSION);
    assert_eq!(reencoded_map.logical_schema_version, 1);
    assert_eq!(reencoded_map.bytes[MJKSMAP_MAGIC_LEN], 2);
    assert_eq!(MajikSignatureMapV1::from_mjksmap(&reencoded_map.bytes).unwrap().to_json(), map.to_json());

    assert!(reencoded_signature.bytes.len() > MJKSIG_HEADER_LEN);
    assert!(reencoded_map.bytes.len() > MJKSMAP_HEADER_LEN);
}

#[test]
fn migration_rejects_malformed_truncated_and_unsupported_containers() {
    let valid_signature = MajikSignatureEnvelopeV1::empty().to_mjksig_bytes().unwrap();
    let valid_map = MajikSignatureMapV1::empty().to_mjksmap_bytes();

    assert!(migrate_mjksig_v1_to_v2(&valid_signature[..MJKSIG_HEADER_LEN - 1]).is_err());
    assert!(migrate_mjksmap_v1_to_v2(&valid_map[..MJKSMAP_HEADER_LEN - 1]).is_err());

    let unsupported_signature = legacy_container(&MJKSIG_MAGIC, 99, b"{}");
    assert!(migrate_mjksig_v1_to_v2(&unsupported_signature).is_err());
    let unsupported_map = legacy_container(&MJKSMAP_MAGIC, 99, b"{}");
    assert!(migrate_mjksmap_v1_to_v2(&unsupported_map).is_err());

    assert!(migrate_mjksig_v1_to_v2(&[1, 2, 3]).is_err(), "non-MJKSIG input must be rejected");
    let malformed_signature_json = legacy_container(&MJKSIG_MAGIC, MJKSIG_JSON_VERSION, b"{not-json");
    assert!(migrate_mjksig_v1_to_v2(&malformed_signature_json).is_err());
    let malformed_map_json = legacy_container(&MJKSMAP_MAGIC, MJKSMAP_JSON_VERSION, b"{not-json");
    assert!(migrate_mjksmap_v1_to_v2(&malformed_map_json).is_err());

    let mut mismatched_length = valid_signature;
    let declared_length = (mismatched_length.len() - MJKSIG_HEADER_LEN + 1) as u32;
    mismatched_length[MJKSIG_MAGIC_LEN + 2..MJKSIG_MAGIC_LEN + 6]
        .copy_from_slice(&declared_length.to_be_bytes());
    assert!(migrate_mjksig_v1_to_v2(&mismatched_length).is_err());

    let mut mismatched_map_length = valid_map;
    let declared_length = (mismatched_map_length.len() - MJKSMAP_HEADER_LEN + 1) as u32;
    mismatched_map_length[MJKSMAP_MAGIC_LEN + 2..MJKSMAP_MAGIC_LEN + 6]
        .copy_from_slice(&declared_length.to_be_bytes());
    assert!(migrate_mjksmap_v1_to_v2(&mismatched_map_length).is_err());
}

#[test]
fn migration_preserves_legacy_v1_tsa_canonical_payload_and_verification() {
    let subject_key = new_key("migration-v1-tsa-subject");
    let tsa_key = new_key("migration-v1-tsa-authority");
    let content = b"legacy V1 TSA canonical bytes must remain verifiable after migration";
    let mut legacy = MajikSignatureV1::sign(content, &subject_key, None).unwrap();

    let request = legacy.build_tsa_request_payload_with_scope(Some(TsaDigestScope::Signature));
    let identity = MajikTsaIdentity {
        id: "tsa.majikah.solutions".into(),
        signer_fingerprint: tsa_key.fingerprint().to_string(),
    };
    let legacy_token =
        MajikSignatureV1::sign_tsa(&request, &tsa_key, identity, Some("2026-12-10T08:30:00.000Z")).unwrap();
    let original_token = legacy_token.clone();

    legacy.add_tsa(legacy_token).unwrap();
    let legacy_json = legacy.to_json();
    let original_verification = legacy.verify_tsa().unwrap();
    assert!(original_verification.valid, "original V1 TSA token: {:?}", original_verification.reason);

    let original_tsa = legacy_json.tsa.as_ref().expect("attached V1 TSA token");
    let migrated = migrate_signature_v1_to_v2(&legacy_json).unwrap();
    let migrated_json = migrated.to_json();
    let migrated_tsa = migrated_json.tsa.as_deref().expect("migrated TSA token");

    assert_eq!(migrated_json.payload_version, 1);
    assert_eq!(migrated_tsa.version, 2);
    assert_eq!(migrated_tsa.payload_version, 1);
    assert_eq!(migrated_tsa.id, original_tsa.id);
    assert_eq!(migrated_tsa.payload.nonce, original_tsa.payload.nonce);
    assert_eq!(migrated_tsa.payload.timestamp, original_tsa.payload.timestamp);
    assert_eq!(migrated_tsa.payload.tsa.id, original_tsa.payload.tsa.id);
    assert_eq!(migrated_tsa.payload.tsa.signer_fingerprint, original_tsa.payload.tsa.signer_fingerprint);
    assert_eq!(migrated_tsa.payload.digest.scope, original_tsa.payload.digest.scope);
    assert_eq!(migrated_tsa.payload.digest.hash.alg, "hash:sha-256");
    assert_eq!(
        hex::decode(&migrated_tsa.payload.digest.hash.hash).unwrap(),
        base64_to_bytes(&original_tsa.payload.digest.value).unwrap()
    );

    // The legacy token's two primitive signatures are copied, not regenerated.
    let migrated_ed = migrated_tsa
        .signature
        .signatures
        .iter()
        .find(|entry| entry.alg == "classic:ed25519")
        .expect("migrated TSA Ed25519 signature");
    let migrated_ml_dsa = migrated_tsa
        .signature
        .signatures
        .iter()
        .find(|entry| entry.alg == "pq:ml-dsa-87")
        .expect("migrated TSA ML-DSA signature");
    assert_eq!(migrated_ed.signature, original_tsa.signature.ed_signature);
    assert_eq!(migrated_ml_dsa.signature, original_tsa.signature.ml_dsa_signature);

    let migrated_record_result = migrated.verify(content, &expected_signer(&subject_key), None).unwrap();
    assert!(
        migrated_record_result.valid,
        "migrated V1 subject signature: {:?}",
        migrated_record_result.reason
    );

    let migrated_tsa_result = migrated.verify_tsa(Some(&expected_signer(&tsa_key))).unwrap();
    assert!(migrated_tsa_result.valid, "migrated V1 TSA canonical payload: {:?}", migrated_tsa_result.reason);
    assert!(migrated_tsa_result.trusted);

    // A CBOR round trip must retain the legacy payload-version discriminator and
    // continue reconstructing the original V1 TSA bytes.
    let restored = MajikSignatureRecordV2::from_cbor(&migrated.to_cbor().unwrap()).unwrap();
    assert_eq!(restored.to_json().tsa.as_deref().unwrap().payload_version, 1);
    let restored_tsa_result = restored.verify_tsa(Some(&expected_signer(&tsa_key))).unwrap();
    assert!(
        restored_tsa_result.valid,
        "CBOR-round-tripped legacy TSA token: {:?}",
        restored_tsa_result.reason
    );
    assert!(restored_tsa_result.trusted);

    // The original V1 token is unchanged by migration.
    assert_eq!(original_token.signature.ed_signature, original_tsa.signature.ed_signature);
    assert_eq!(original_token.signature.ml_dsa_signature, original_tsa.signature.ml_dsa_signature);

    // TypeScript limits migrated V1 TSA tokens when attaching them to a native
    // V2 signature: signature scope is not portable, and SHA-256 content scope
    // cannot be rebound to a different content-hash algorithm.
    let fresh_v2_subject = MajikSignatureRecordV2::sign(content, &subject_key, None).unwrap();
    let signature_scope_rejection = fresh_v2_subject
        .with_tsa((*migrated_tsa).clone(), Some(&expected_signer(&tsa_key)))
        .unwrap_err();
    assert!(signature_scope_rejection
        .to_string()
        .contains("A migrated v1 TSA token can only attest SHA-256 content scope on a v2 signature"));

    let mut content_scope_legacy =
        MajikSignatureV1::sign(content, &subject_key, None).unwrap();
    let content_request =
        content_scope_legacy.build_tsa_request_payload_with_scope(Some(TsaDigestScope::Content));
    let content_token = MajikSignatureV1::sign_tsa(
        &content_request,
        &tsa_key,
        MajikTsaIdentity {
            id: "tsa.majikah.solutions".into(),
            signer_fingerprint: tsa_key.fingerprint().to_string(),
        },
        Some("2026-12-10T08:30:00.000Z"),
    ).unwrap();
    content_scope_legacy.add_tsa(content_token).unwrap();
    let migrated_content = migrate_signature_v1_to_v2(&content_scope_legacy.to_json()).unwrap();
    let migrated_content_token = migrated_content.to_json().tsa.unwrap();

    let non_sha_options = SignOptionsV2 {
        hash_algorithm: Some(HashAlgorithmId::Sha3_256),
        ..SignOptionsV2::default()
    };
    let non_sha_subject =
        MajikSignatureRecordV2::sign(content, &subject_key, Some(&non_sha_options)).unwrap();
    let non_sha_rejection = non_sha_subject
        .with_tsa(*migrated_content_token, Some(&expected_signer(&tsa_key)))
        .unwrap_err();
    assert!(non_sha_rejection
        .to_string()
        .contains("A migrated v1 TSA token can only attest SHA-256 content scope on a v2 signature"));
}
