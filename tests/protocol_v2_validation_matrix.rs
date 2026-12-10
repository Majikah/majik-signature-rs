//! Table-driven V2 record-shape rejection and wire decoding matrix.

mod common;

use common::new_key;
use ciborium::value::Value;
use majik_signature::core::cbor::{decode_cbor, encode_cbor};
use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
use majik_signature::protocol::v2::types::MajikSignatureV2JSON;

fn record() -> MajikSignatureRecordV2 {
    let key = new_key("v2-record-validation-matrix");
    MajikSignatureRecordV2::sign(b"V2 record shape validation matrix", &key, None).unwrap()
}

fn assert_rejected(
    baseline: &MajikSignatureV2JSON,
    label: &str,
    mutate: impl FnOnce(&mut MajikSignatureV2JSON),
) {
    let mut candidate = baseline.clone();
    mutate(&mut candidate);
    assert!(
        MajikSignatureRecordV2::from_json(candidate).is_err(),
        "{label} must be rejected by the V2 record validator"
    );
}


fn replace_first_cbor_array_entry_identifier(
    value: &mut Value,
    array_name: &str,
    identifier_name: &str,
    algorithm: &str,
) {
    let Value::Map(fields) = value else {
        panic!("V2 signature CBOR root must be a map");
    };
    let array = fields
        .iter_mut()
        .find_map(|(key, value)| match key {
            Value::Text(key) if key == array_name => Some(value),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing CBOR array {array_name}"));
    let Value::Array(entries) = array else {
        panic!("CBOR field {array_name} must be an array");
    };
    let entry = entries.first_mut().expect("V2 signature has at least one entry");
    let Value::Map(fields) = entry else {
        panic!("V2 {array_name} entry must be a map");
    };
    let identifier = fields
        .iter_mut()
        .find_map(|(key, value)| match key {
            Value::Text(key) if key == identifier_name => Some(value),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing CBOR identifier {identifier_name}"));
    *identifier = Value::Text(algorithm.to_string());
}

#[test]
fn v2_record_validation_rejects_version_hash_and_timestamp_boundaries() {
    let baseline = record().to_json();
    assert!(MajikSignatureRecordV2::from_json(baseline.clone()).is_ok());

    assert_rejected(&baseline, "record version", |value| value.version = 1);
    assert_rejected(&baseline, "payload version below range", |value| value.payload_version = 0);
    assert_rejected(&baseline, "payload version above range", |value| value.payload_version = 3);
    assert_rejected(&baseline, "empty signer identity", |value| value.signer_id.clear());
    assert_rejected(&baseline, "invalid calendar timestamp", |value| {
        value.timestamp = "2026-02-30T00:00:00.000Z".into();
    });
    assert_rejected(&baseline, "unknown content hash algorithm", |value| {
        value.content_hash.alg = "hash:unknown".into();
    });
    assert_rejected(&baseline, "short content hash", |value| {
        value.content_hash.hash = "00".repeat(31);
    });
    assert_rejected(&baseline, "invalid validUntil timestamp", |value| {
        value.valid_until = Some("not-a-timestamp".into());
    });
}

#[test]
fn v2_record_validation_rejects_key_signature_set_and_encoding_mismatches() {
    let baseline = record().to_json();

    assert_rejected(&baseline, "empty key set", |value| value.keys.clear());
    assert_rejected(&baseline, "empty signature set", |value| value.signatures.clear());
    assert_rejected(&baseline, "incomplete signature set", |value| {
        value.signatures.pop();
    });
    assert_rejected(&baseline, "unsorted key set", |value| value.keys.reverse());
    assert_rejected(&baseline, "unsorted signature set", |value| value.signatures.reverse());
    assert_rejected(&baseline, "malformed public-key encoding", |value| {
        value.keys[0].public_key = "AA==".into();
    });
    assert_rejected(&baseline, "malformed signature encoding", |value| {
        value.signatures[0].signature = "AA==".into();
    });
}

#[test]
fn v2_record_json_and_cbor_decoders_reject_unknown_missing_and_trailing_data() {
    let signed = record();
    let baseline = signed.to_json();

    let mut unknown_field = serde_json::to_value(&baseline).unwrap();
    unknown_field["unexpectedField"] = serde_json::json!(true);
    assert!(serde_json::from_value::<MajikSignatureV2JSON>(unknown_field).is_err());

    let mut missing_field = serde_json::to_value(&baseline).unwrap();
    missing_field.as_object_mut().unwrap().remove("keys");
    assert!(serde_json::from_value::<MajikSignatureV2JSON>(missing_field).is_err());

    let encoded = signed.to_cbor().unwrap();
    let decoded = MajikSignatureRecordV2::from_cbor(&encoded).unwrap();
    assert_eq!(decoded.to_json(), baseline);

    let mut trailing = encoded;
    trailing.push(0xf6); // a second top-level CBOR null item
    assert!(MajikSignatureRecordV2::from_cbor(&trailing).is_err());
}

#[test]
fn v2_record_validation_rejects_unknown_and_non_signature_algorithm_wire_ids() {
    let baseline = record().to_json();
    let unsupported = [
        "pq:fn-dsa-512",
        "pq:ml-kem-768",
        "hash:sha-256",
        "pq:future-signature",
    ];

    let encoded_record = record().to_cbor().unwrap();
    for algorithm in unsupported {
        assert_rejected(&baseline, &format!("unsupported key algorithm {algorithm}"), |value| {
            value.keys[0].id = algorithm.into();
        });
        assert_rejected(&baseline, &format!("unsupported signature algorithm {algorithm}"), |value| {
            value.signatures[0].alg = algorithm.into();
        });

        for (array_name, identifier_name) in [("keys", "id"), ("signatures", "alg")] {
            let mut wire = decode_cbor(&encoded_record).unwrap();
            replace_first_cbor_array_entry_identifier(
                &mut wire,
                array_name,
                identifier_name,
                algorithm,
            );
            let malformed_wire = encode_cbor(&wire).unwrap();
            assert!(
                MajikSignatureRecordV2::from_cbor(&malformed_wire).is_err(),
                "CBOR {array_name} identifier {algorithm} must be rejected"
            );
        }
    }
}
