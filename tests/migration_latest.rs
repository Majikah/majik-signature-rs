//! Latest-schema migration dispatch for typed, JSON, and binary artifacts.

mod common;

use common::new_key;
use majik_signature::protocol::v1::envelope::MajikSignatureEnvelope as MajikSignatureEnvelopeV1;
use majik_signature::protocol::v1::mjksmap::MajikSignatureMap as MajikSignatureMapV1;
use majik_signature::protocol::v1::signature::MajikSignature as MajikSignatureV1;
use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use majik_signature::protocol::v2::mjksmap::MajikSignatureMapV2;
use majik_signature::utils::{
    migrate_to_latest, migrate_to_latest_bytes, migrate_to_latest_json, MigratedMajikArtifact,
    MigrationInput,
};

#[test]
fn migrates_typed_and_json_v1_signature_records_without_resigning() {
    let key = new_key("migrate-latest-signature");
    let content = b"migrate_to_latest must preserve V1 signed payloads";
    let legacy = MajikSignatureV1::sign(content, &key, None).unwrap();
    let legacy_json = legacy.to_json();

    let typed = migrate_to_latest(MigrationInput::SignatureV1(&legacy_json)).unwrap();
    let typed_record = match typed {
        MigratedMajikArtifact::Signature { value } => value,
        other => panic!("unexpected migration result: {other:?}"),
    };
    assert_eq!(typed_record.to_json().version, 2);
    assert_eq!(typed_record.to_json().payload_version, 1);
    assert!(typed_record
        .verify(content, &majik_signature::protocol::v2::types::ExpectedSignerV2::from_majik_key(
            &key,
            &["classic:ed25519".into(), "pq:ml-dsa-87".into()],
        ).unwrap(), None)
        .unwrap()
        .valid);

    let json = serde_json::to_value(&legacy_json).unwrap();
    let migrated_json = migrate_to_latest_json(&json).unwrap();
    match migrated_json {
        MigratedMajikArtifact::Signature { value } => {
            assert_eq!(value.to_json().payload_version, 1);
        }
        other => panic!("unexpected JSON migration result: {other:?}"),
    }

    let json_text = serde_json::to_string(&legacy_json).unwrap();
    let migrated_text = migrate_to_latest(MigrationInput::JsonText(&json_text)).unwrap();
    assert!(matches!(
        migrated_text,
        MigratedMajikArtifact::Signature { value } if value.to_json().payload_version == 1
    ));
}

#[test]
fn migrates_v1_and_normalizes_v2_logical_envelopes_and_maps() {
    let legacy_envelope = MajikSignatureEnvelopeV1::empty();
    let v1_envelope_json = serde_json::to_value(legacy_envelope.to_json()).unwrap();
    let migrated_envelope = migrate_to_latest(MigrationInput::Json(&v1_envelope_json)).unwrap();
    assert!(matches!(
        migrated_envelope,
        MigratedMajikArtifact::Envelope { value } if value.to_json().version == 2
    ));

    let v2_envelope = MajikSignatureEnvelopeV2::empty();
    let v2_json = serde_json::to_value(v2_envelope.to_json()).unwrap();
    let normalized_envelope = migrate_to_latest_json(&v2_json).unwrap();
    assert!(matches!(
        normalized_envelope,
        MigratedMajikArtifact::Envelope { value } if value.to_json().version == 2
    ));

    let legacy_map = MajikSignatureMapV1::empty();
    let v1_map_json = serde_json::to_value(legacy_map.to_json()).unwrap();
    let migrated_map = migrate_to_latest(MigrationInput::Json(&v1_map_json)).unwrap();
    assert!(matches!(
        migrated_map,
        MigratedMajikArtifact::Mjksmap { value, bytes: None } if value.to_json().version == 2
    ));

    let v2_map = MajikSignatureMapV2::empty(Some("2026-12-10T00:00:00.000Z".into())).unwrap();
    let v2_map_json = serde_json::to_value(v2_map.to_json()).unwrap();
    let normalized_map = migrate_to_latest_json(&v2_map_json).unwrap();
    assert!(matches!(
        normalized_map,
        MigratedMajikArtifact::Mjksmap { value, bytes: None } if value.to_json().version == 2
    ));
}

#[test]
fn migrates_v1_binary_containers_and_reencodes_v2_binary_containers() {
    let v1_envelope = MajikSignatureEnvelopeV1::empty();
    let v1_mjksig = v1_envelope.to_mjksig_bytes().unwrap();
    let migrated = migrate_to_latest_bytes(&v1_mjksig).unwrap();
    let migrated_bytes = match migrated {
        MigratedMajikArtifact::Mjksig { value, bytes } => {
            assert_eq!(value.to_json().version, 2);
            bytes
        }
        other => panic!("unexpected MJKSIG migration result: {other:?}"),
    };
    assert_eq!(
        MajikSignatureEnvelopeV2::from_mjksig(&migrated_bytes).unwrap().to_json().version,
        2
    );

    let v1_map = MajikSignatureMapV1::empty();
    let v1_mjksmap = v1_map.to_mjksmap_bytes();
    let migrated_map = migrate_to_latest(MigrationInput::Binary(&v1_mjksmap)).unwrap();
    match migrated_map {
        MigratedMajikArtifact::Mjksmap { value, bytes: Some(bytes) } => {
            assert_eq!(value.to_json().version, 2);
            assert_eq!(MajikSignatureMapV2::from_mjksmap(&bytes).unwrap().to_json(), value.to_json());
        }
        other => panic!("unexpected MJKSMAP migration result: {other:?}"),
    }

    let v2_mjksmap = MajikSignatureMapV2::empty(Some("2026-12-10T00:00:00.000Z".into()))
        .unwrap()
        .to_mjksmap_bytes()
        .unwrap();
    assert!(matches!(
        migrate_to_latest(MigrationInput::Binary(&v2_mjksmap)).unwrap(),
        MigratedMajikArtifact::Mjksmap { bytes: Some(_), .. }
    ));
}

#[test]
fn rejects_unknown_malformed_and_non_json_latest_migration_inputs() {
    assert!(migrate_to_latest(MigrationInput::Binary(b"not a Majik artifact")).is_err());
    assert!(migrate_to_latest(MigrationInput::JsonText("{not-json")).is_err());
    assert!(migrate_to_latest_json(&serde_json::json!({
        "version": 99,
        "signerId": "not-a-valid-signature",
        "edSignature": "bad"
    }))
    .is_err());
}
