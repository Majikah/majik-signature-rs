//! Direct V1/V2 parser boundaries for logical JSON and raw CBOR wire models.
//!
//! Cross-generation migration is explicit: V2 may import a V1 record through
//! `from_legacy_json`, but ordinary versioned parsers must not reinterpret a
//! record or envelope from the other generation.

mod common;

use common::new_key;
use majik_signature::protocol::v1::envelope::MajikSignatureEnvelope as V1Envelope;
use majik_signature::protocol::v1::signature::MajikSignature as V1Signature;
use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2 as V2Envelope;
use majik_signature::protocol::v2::signature::MajikSignatureRecordV2 as V2Signature;
use majik_signature::protocol::v2::types::{MajikSignatureV2JSON, MultiSigEnvelopeV2JSON};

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
