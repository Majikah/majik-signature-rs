//! Direct V1/V2 parser boundaries for logical JSON and raw CBOR wire models.
//!
//! Cross-generation migration is explicit: V2 may import a V1 record through
//! `from_legacy_json`, but ordinary versioned parsers must not reinterpret a
//! record or envelope from the other generation.

mod common;

use ciborium::value::Value;
use common::new_key;
use majik_signature::core::cbor::{decode_cbor, encode_cbor};
use majik_signature::core::constants::{
    MJKSIG_JSON_VERSION, MJKSIG_MAGIC, MJKSMAP_JSON_VERSION, MJKSMAP_MAGIC,
};
use majik_signature::protocol::v1::envelope::MajikSignatureEnvelope as V1Envelope;
use majik_signature::protocol::v1::mjksmap::MajikSignatureMap as V1Map;
use majik_signature::protocol::v1::signature::MajikSignature as V1Signature;
use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2 as V2Envelope;
use majik_signature::protocol::v2::mjksmap::MajikSignatureMapV2 as V2Map;
use majik_signature::protocol::v2::signature::MajikSignatureRecordV2 as V2Signature;
use majik_signature::protocol::v2::types::{
    EnvelopeAlgorithmRuleV2, EnvelopePolicyOptionsV2, EnvelopeSignerRuleV2, MajikSignatureV2JSON,
    MultiSigEnvelopeV2JSON,
};
use majik_signature::utils::{migrate_to_latest_bytes, MigratedMajikArtifact};
use majik_signature::protocol::v2::types::{
    EnvelopeAlgorithmRuleV2, EnvelopePolicyOptionsV2, EnvelopeSignerRuleV2, MajikSignatureV2JSON,
    MultiSigEnvelopeV2JSON,
};

fn v2_signature_accepts_json(value: serde_json::Value) -> bool {
    serde_json::from_value::<MajikSignatureV2JSON>(value)
        .ok()
        .is_some_and(|json| V2Signature::from_json(json).is_ok())
}

fn v2_envelope_accepts_json(value: serde_json::Value) -> bool {
    serde_json::from_value::<MultiSigEnvelopeV2JSON>(value)
        .ok()
        .is_some_and(|json| V2Envelope::from_json(json).is_ok())
}

#[test]
fn versioned_signature_parsers_reject_opposite_generation_json_and_cbor() {
    let key = new_key("cross-generation-signature-wire");
    let content = b"V1 and V2 signature records have distinct logical wire schemas";
    let v1 = V1Signature::sign(content, &key, None).unwrap();
    let v2 = V2Signature::sign(content, &key, None).unwrap();

    let v1_json = serde_json::to_value(v1.to_json()).unwrap();
    let v2_json = serde_json::to_value(v2.to_json()).unwrap();

    assert!(V1Signature::from_json_value(&v2_json).is_err(), "V1 must not parse a V2 record");
    assert!(!v2_signature_accepts_json(v1_json), "V2 must not parse a V1 record");

    let v1_cbor = v1.to_cbor().unwrap();
    let v2_cbor = v2.to_cbor().unwrap();
    assert!(V1Signature::from_cbor(&v2_cbor).is_err(), "V1 CBOR parser must reject V2 wire data");
    assert!(V2Signature::from_cbor(&v1_cbor).is_err(), "V2 CBOR parser must reject V1 wire data");

    // V1-to-V2 conversion is available only through the explicit migration API.
    assert!(V2Signature::from_legacy_json(&v1.to_json()).is_ok());
}

#[test]
fn versioned_envelope_parsers_reject_opposite_generation_json_and_cbor() {
    let key = new_key("cross-generation-envelope-wire");
    let content = b"V1 and V2 envelope records have distinct logical wire schemas";
    let v1_signature = V1Signature::sign(content, &key, None).unwrap();
    let v2_signature = V2Signature::sign(content, &key, None).unwrap();

    let v1 = V1Envelope::empty().with_signature(v1_signature.to_json()).unwrap();
    let v2 = V2Envelope::empty().with_signature(&v2_signature).unwrap();

    let v1_json = serde_json::to_value(v1.to_json()).unwrap();
    let v2_json = serde_json::to_value(v2.to_json()).unwrap();

    assert!(V1Envelope::from_json_value(v2_json).is_err(), "V1 must not parse a V2 envelope");
    assert!(!v2_envelope_accepts_json(v1_json), "V2 must not parse a V1 envelope");

    let v1_cbor = v1.to_cbor().unwrap();
    let v2_cbor = v2.to_cbor().unwrap();
    assert!(V1Envelope::from_cbor(&v2_cbor).is_err(), "V1 CBOR parser must reject V2 wire data");
    assert!(V2Envelope::from_cbor(&v1_cbor).is_err(), "V2 CBOR parser must reject V1 wire data");
}

fn set_cbor_map_field(value: &mut Value, field: &str, replacement: Value) {
    let Value::Map(fields) = value else {
        panic!("CBOR value containing {field} must be a map");
    };
    let target = fields
        .iter_mut()
        .find_map(|(key, value)| match key {
            Value::Text(name) if name == field => Some(value),
            _ => None,
        })
        .unwrap_or_else(|| panic!("CBOR map is missing field {field}"));
    *target = replacement;
}

#[test]
fn logical_envelope_and_policy_versions_reject_unsupported_json_and_cbor() {
    let key = new_key("unsupported-logical-schema-versions");
    let content = b"unsupported logical versions must fail closed";
    let v1_signature = V1Signature::sign(content, &key, None).unwrap();
    let v2_signature = V2Signature::sign(content, &key, None).unwrap();

    let v1 = V1Envelope::empty().with_signature(v1_signature.to_json()).unwrap();
    let v2 = V2Envelope::empty().with_signature(&v2_signature).unwrap();

    let v1_json = serde_json::to_value(v1.to_json()).unwrap();
    for unsupported in [0, 2, 99] {
        let mut candidate = v1_json.clone();
        candidate["version"] = serde_json::json!(unsupported);
        assert!(
            V1Envelope::from_json_value(candidate).is_err(),
            "V1 JSON envelope version {unsupported} must be rejected"
        );

        let mut wire = decode_cbor(&v1.to_cbor().unwrap()).unwrap();
        set_cbor_map_field(&mut wire, "version", Value::Integer(unsupported.into()));
        let bytes = encode_cbor(&wire).unwrap();
        assert!(
            V1Envelope::from_cbor(&bytes).is_err(),
            "V1 CBOR envelope version {unsupported} must be rejected"
        );
    }

    let v2_json = serde_json::to_value(v2.to_json()).unwrap();
    for unsupported in [0, 1, 3, 99] {
        let mut candidate = v2_json.clone();
        candidate["version"] = serde_json::json!(unsupported);
        assert!(
            !v2_envelope_accepts_json(candidate),
            "V2 JSON envelope version {unsupported} must be rejected"
        );

        let mut wire = decode_cbor(&v2.to_cbor().unwrap()).unwrap();
        set_cbor_map_field(&mut wire, "version", Value::Integer(unsupported.into()));
        let bytes = encode_cbor(&wire).unwrap();
        assert!(
            V2Envelope::from_cbor(&bytes).is_err(),
            "V2 CBOR envelope version {unsupported} must be rejected"
        );
    }

    // V2 policy version 2 is not a forward-compatible variant of policy v1.
    let policy_issuer_id = key.fingerprint().to_string();
    let policy_envelope = V2Envelope::empty()
        .with_policy(
            EnvelopePolicyOptionsV2 {
                signers: EnvelopeSignerRuleV2::Open,
                algorithms: EnvelopeAlgorithmRuleV2::Issuer,
            },
            &policy_issuer_id,
        )
        .unwrap();
    let mut invalid_policy_json = serde_json::to_value(policy_envelope.to_json()).unwrap();
    invalid_policy_json["policy"]["version"] = serde_json::json!(2);
    assert!(
        !v2_envelope_accepts_json(invalid_policy_json),
        "unsupported V2 policy JSON version must be rejected"
    );

    let mut invalid_policy_cbor = decode_cbor(&policy_envelope.to_cbor().unwrap()).unwrap();
    let Value::Map(root) = &mut invalid_policy_cbor else {
        panic!("V2 envelope CBOR root must be a map");
    };
    let policy = root
        .iter_mut()
        .find_map(|(key, value)| match key {
            Value::Text(name) if name == "policy" => Some(value),
            _ => None,
        })
        .expect("V2 envelope CBOR policy field");
    set_cbor_map_field(policy, "version", Value::Integer(2.into()));
    let invalid_policy_bytes = encode_cbor(&invalid_policy_cbor).unwrap();
    assert!(
        V2Envelope::from_cbor(&invalid_policy_bytes).is_err(),
        "unsupported V2 policy CBOR version must be rejected"
    );
}

fn wrap_container(magic: &[u8], version: u8, payload: &[u8]) -> Vec<u8> {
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
fn mjksig_container_encoding_and_logical_schema_matrix_is_explicit() {
    let key = new_key("mjksig-container-schema-matrix");
    let content = b"physical MJKSIG encoding and logical schema version are independent";
    let legacy_record = V1Signature::sign(content, &key, None).unwrap();
    let latest_record = V2Signature::sign(content, &key, None).unwrap();
    let migrated_record = V2Signature::from_legacy_json(&legacy_record.to_json()).unwrap();

    let legacy_envelope = V1Envelope::empty().with_signature(legacy_record.to_json()).unwrap();
    let latest_envelope_with_v1_payload = V2Envelope::empty().with_signature(&migrated_record).unwrap();
    let latest_envelope_with_v2_payload = V2Envelope::empty().with_signature(&latest_record).unwrap();

    // Legacy JSON container + logical V1 is accepted by V1 and explicitly
    // imported by V2. Migration must preserve payloadVersion 1.
    let legacy_json_payload = serde_json::to_vec(&legacy_envelope.to_json()).unwrap();
    let legacy_json_container = wrap_container(&MJKSIG_MAGIC, MJKSIG_JSON_VERSION, &legacy_json_payload);
    assert_eq!(V1Envelope::from_mjksig(&legacy_json_container).unwrap().version(), 1);
    let imported_json = V2Envelope::from_mjksig(&legacy_json_container).unwrap();
    assert_eq!(imported_json.to_json().version, 2);
    assert_eq!(imported_json.signatures()[0].to_json().payload_version, 1);

    // Current CBOR container + logical V1 is also a supported historical
    // combination. Both loaders understand V1; V2 performs explicit migration.
    let legacy_cbor_container = legacy_envelope.to_mjksig_bytes().unwrap();
    assert_eq!(V1Envelope::from_mjksig(&legacy_cbor_container).unwrap().version(), 1);
    let imported_cbor = V2Envelope::from_mjksig(&legacy_cbor_container).unwrap();
    assert_eq!(imported_cbor.signatures()[0].to_json().payload_version, 1);

    // Current CBOR + logical V2 is accepted only by V2. Both V2 payload
    // generations remain meaningful inside a schema-v2 envelope.
    let latest_v1_payload_container = latest_envelope_with_v1_payload.to_mjksig_bytes().unwrap();
    assert!(V1Envelope::from_mjksig(&latest_v1_payload_container).is_err());
    assert_eq!(
        V2Envelope::from_mjksig(&latest_v1_payload_container).unwrap().signatures()[0]
            .to_json()
            .payload_version,
        1
    );

    let latest_v2_payload_container = latest_envelope_with_v2_payload.to_mjksig_bytes().unwrap();
    assert!(V1Envelope::from_mjksig(&latest_v2_payload_container).is_err());
    assert_eq!(
        V2Envelope::from_mjksig(&latest_v2_payload_container).unwrap().signatures()[0]
            .to_json()
            .payload_version,
        2
    );

    // A V2 logical model cannot be smuggled into the legacy JSON container
    // encoding; that encoding is defined for V1 JSON and must not auto-upgrade.
    let misplaced_v2_json = serde_json::to_vec(&latest_envelope_with_v2_payload.to_json()).unwrap();
    let invalid_container = wrap_container(&MJKSIG_MAGIC, MJKSIG_JSON_VERSION, &misplaced_v2_json);
    assert!(V1Envelope::from_mjksig(&invalid_container).is_err());
    assert!(V2Envelope::from_mjksig(&invalid_container).is_err());

    // The universal migration facade normalizes both supported V1 physical
    // encodings into current V2 CBOR without rewriting the V1 signature payload.
    for input in [&legacy_json_container, &legacy_cbor_container] {
        let migrated = migrate_to_latest_bytes(input).expect("migrate historical MJKSIG");
        let MigratedMajikArtifact::Mjksig { value, bytes } = migrated else {
            panic!("expected migrated MJKSIG result");
        };
        assert_eq!(value.to_json().version, 2);
        assert_eq!(value.signatures()[0].to_json().payload_version, 1);
        assert_eq!(V2Envelope::from_mjksig(&bytes).unwrap().to_json(), value.to_json());
    }
}

#[test]
fn mjksmap_container_encoding_and_logical_schema_matrix_is_explicit() {
    let legacy_map = V1Map::empty();
    let latest_map = V2Map::empty(None).unwrap();

    // Legacy JSON container + logical V1.
    let legacy_json_payload = serde_json::to_vec(&legacy_map.to_json()).unwrap();
    let legacy_json_container = wrap_container(&MJKSMAP_MAGIC, MJKSMAP_JSON_VERSION, &legacy_json_payload);
    assert_eq!(V1Map::from_mjksmap(&legacy_json_container).unwrap().to_json().version, 1);
    assert_eq!(V2Map::from_mjksmap(&legacy_json_container).unwrap().to_json().version, 2);

    // Current CBOR container + logical V1 remains readable by the historical
    // parser and migratable by the V2 parser.
    let legacy_cbor_container = legacy_map.to_mjksmap_bytes();
    assert_eq!(V1Map::from_mjksmap(&legacy_cbor_container).unwrap().to_json().version, 1);
    let imported_legacy = V2Map::from_mjksmap(&legacy_cbor_container).unwrap();
    assert_eq!(imported_legacy.to_json().version, 2);
    assert!(imported_legacy.verify_hash().unwrap());

    // Current CBOR container + logical V2 is V2-only.
    let latest_cbor_container = latest_map.to_mjksmap_bytes().unwrap();
    assert!(V1Map::from_mjksmap(&latest_cbor_container).is_err());
    let parsed_latest = V2Map::from_mjksmap(&latest_cbor_container).unwrap();
    assert_eq!(parsed_latest.to_json(), latest_map.to_json());
    assert!(parsed_latest.verify_hash().unwrap());

    // The legacy JSON container version does not silently carry a V2 map.
    let misplaced_v2_json = serde_json::to_vec(&latest_map.to_json()).unwrap();
    let invalid_container = wrap_container(&MJKSMAP_MAGIC, MJKSMAP_JSON_VERSION, &misplaced_v2_json);
    assert!(V1Map::from_mjksmap(&invalid_container).is_err());
    assert!(V2Map::from_mjksmap(&invalid_container).is_err());

    // Both historical container encodings are normalized to a V2 map with a
    // newly derived, valid root commitment by the universal migration facade.
    for input in [&legacy_json_container, &legacy_cbor_container] {
        let migrated = migrate_to_latest_bytes(input).expect("migrate historical MJKSMAP");
        let MigratedMajikArtifact::Mjksmap { value, bytes: Some(bytes) } = migrated else {
            panic!("expected migrated MJKSMAP result");
        };
        assert_eq!(value.to_json().version, 2);
        assert!(value.verify_hash().unwrap());
        assert_eq!(V2Map::from_mjksmap(&bytes).unwrap().to_json(), value.to_json());
    }
}
