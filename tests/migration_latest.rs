//! Latest-schema migration dispatch for typed, JSON, and binary artifacts.

mod common;

use common::new_key;
use majik_signature::protocol::v1::envelope::MajikSignatureEnvelope as MajikSignatureEnvelopeV1;
use majik_signature::protocol::v1::mjksmap::MajikSignatureMap as MajikSignatureMapV1;
use majik_signature::protocol::v1::signature::MajikSignature as MajikSignatureV1;
use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use majik_signature::protocol::v2::mjksmap::MajikSignatureMapV2;
use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
use majik_signature::utils::{
    migrate_to_latest, migrate_to_latest_bytes, migrate_to_latest_json, MigratedMajikArtifact, MigrationInput,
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
    let trusted = majik_signature::protocol::v2::types::ExpectedSignerV2::from_majik_key(
        &key,
        &["classic:ed25519".into(), "pq:ml-dsa-87".into()],
    )
    .unwrap();
    assert!(typed_record.verify(content, &trusted, None).unwrap().valid);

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
    assert_eq!(MajikSignatureEnvelopeV2::from_mjksig(&migrated_bytes).unwrap().to_json().version, 2);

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

#[test]
fn migrate_to_latest_accepts_typed_v1_and_v2_protocol_instances() {
    let key = new_key("migrate-latest-typed-instances");
    let content = b"latest migration accepts typed protocol model instances";

    let v1_signature = MajikSignatureV1::sign(content, &key, None).unwrap();
    let migrated_v1_signature =
        migrate_to_latest(MigrationInput::SignatureV1Instance(&v1_signature)).unwrap();
    assert!(matches!(
        migrated_v1_signature,
        MigratedMajikArtifact::Signature { value }
            if value.to_json().version == 2 && value.to_json().payload_version == 1
    ));

    let v2_signature = MajikSignatureRecordV2::sign(content, &key, None).unwrap();
    let migrated_v2_signature =
        migrate_to_latest(MigrationInput::SignatureV2Instance(&v2_signature)).unwrap();
    assert!(matches!(
        migrated_v2_signature,
        MigratedMajikArtifact::Signature { value }
            if value.to_json() == v2_signature.to_json()
    ));

    let v1_envelope = MajikSignatureEnvelopeV1::empty().with_signature(v1_signature.to_json()).unwrap();
    let migrated_v1_envelope = migrate_to_latest(MigrationInput::EnvelopeV1Instance(&v1_envelope)).unwrap();
    assert!(matches!(
        migrated_v1_envelope,
        MigratedMajikArtifact::Envelope { value }
            if value.to_json().version == 2
                && value.signatures()[0].to_json().payload_version == 1
    ));

    let v2_envelope = MajikSignatureEnvelopeV2::empty();
    let migrated_v2_envelope = migrate_to_latest(MigrationInput::EnvelopeV2Instance(&v2_envelope)).unwrap();
    assert!(matches!(
        migrated_v2_envelope,
        MigratedMajikArtifact::Envelope { value }
            if value.to_json() == v2_envelope.to_json()
    ));

    let v1_map = MajikSignatureMapV1::empty();
    let migrated_v1_map = migrate_to_latest(MigrationInput::MjksmapV1Instance(&v1_map)).unwrap();
    assert!(matches!(
        migrated_v1_map,
        MigratedMajikArtifact::Mjksmap { value, bytes: None }
            if value.to_json().version == 2 && value.verify_hash().unwrap()
    ));

    let v2_map = MajikSignatureMapV2::empty(Some("2026-12-11T12:00:00.000Z".into())).unwrap();
    let migrated_v2_map = migrate_to_latest(MigrationInput::MjksmapV2Instance(&v2_map)).unwrap();
    assert!(matches!(
        migrated_v2_map,
        MigratedMajikArtifact::Mjksmap { value, bytes: None }
            if value.to_json() == v2_map.to_json() && value.verify_hash().unwrap()
    ));
}

#[test]
fn migrates_integral_float_schema_versions_and_rejects_non_object_json_roots() {
    let key = new_key("migrate-integral-float-schema-version");
    let signature = MajikSignatureV1::sign(
        b"JSON.parse treats integer and integral float schema versions alike",
        &key,
        None,
    )
    .unwrap();
    let mut legacy_json = serde_json::to_value(signature.to_json()).unwrap();
    legacy_json["version"] = serde_json::json!(1.0);
    let migrated = migrate_to_latest_json(&legacy_json).unwrap();
    assert!(matches!(
        migrated,
        MigratedMajikArtifact::Signature { value }
            if value.to_json().version == 2 && value.to_json().payload_version == 1
    ));

    for invalid_root in [
        serde_json::Value::Null,
        serde_json::json!([]),
        serde_json::json!(true),
        serde_json::json!(42),
        serde_json::json!("not an artifact"),
    ] {
        assert!(migrate_to_latest_json(&invalid_root).is_err(), "{invalid_root}");
    }
    assert!(migrate_to_latest(MigrationInput::JsonText("null")).is_err());
    assert!(migrate_to_latest(MigrationInput::JsonText("[]")).is_err());
}
