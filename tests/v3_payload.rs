use majik_signature::core::cbor::deterministic::{
    decode_deterministic_cbor, DeterministicCborValue as Value,
};
use majik_signature::core::hash::bytes_to_base64;
use majik_signature::{
    build_signing_payload_v3, HashAlgorithmId, MajikHash, MajikHashJSON, PayloadFieldsV3, PayloadKeyEntryV3,
    MAJIK_SIGNATURE_V3_DOMAIN,
};

fn hash_json(byte: u8) -> MajikHashJSON {
    MajikHash::from_bytes(&[byte; 32], HashAlgorithmId::Sha256).unwrap().to_json()
}

fn fields<'a>(
    signer_id: &'a str,
    algorithms: &'a [String],
    keys: &'a [PayloadKeyEntryV3<'a>],
    content_hash: &'a MajikHashJSON,
    policy_hash: &'a MajikHashJSON,
) -> PayloadFieldsV3<'a> {
    PayloadFieldsV3 {
        signer_id,
        algorithms,
        keys,
        timestamp: "2027-01-01T00:00:00.000Z",
        content_hash,
        content_type: None,
        policy_hash,
        valid_until: None,
        version_chain_hash: None,
        session_context_hash: None,
        previous_signature_hash: None,
    }
}

fn decode_map(payload: &[u8]) -> Vec<(String, Value)> {
    let body = payload.strip_prefix(MAJIK_SIGNATURE_V3_DOMAIN.as_bytes()).unwrap();
    let Value::Map(entries) = decode_deterministic_cbor(body).unwrap() else {
        panic!("V3 signing payload must be a CBOR map");
    };
    entries
}

#[test]
fn v3_signing_payload_uses_domain_separation_and_raw_hash_bytes() {
    let fingerprint = bytes_to_base64(&[0x11; 32]);
    let public_key = bytes_to_base64(&[0x22; 32]);
    let algorithms = vec!["classic:ed25519".to_string()];
    let keys = [PayloadKeyEntryV3 { id: "classic:ed25519", public_key: &public_key }];
    let content_hash = hash_json(0x33);
    let policy_hash = hash_json(0x44);
    let payload =
        build_signing_payload_v3(&fields(&fingerprint, &algorithms, &keys, &content_hash, &policy_hash))
            .unwrap();

    assert!(payload.starts_with(MAJIK_SIGNATURE_V3_DOMAIN.as_bytes()));
    let meta = decode_map(&payload);
    assert!(meta.iter().any(|(key, value)| key == "v" && *value == Value::Integer(3)));
    assert!(meta.iter().any(|(key, value)| key == "ct" && *value == Value::Null));
    let hash = meta.iter().find(|(key, _)| key == "hash").unwrap();
    let Value::Map(hash) = &hash.1 else { panic!("hash must use the raw CBOR hash model") };
    assert!(hash.iter().any(|(key, value)| key == "hash" && *value == Value::Bytes(vec![0x33; 32])));
}

#[test]
fn v3_payload_sorts_algorithm_and_key_sets_without_mutating_the_inputs() {
    let fingerprint = bytes_to_base64(&[0x11; 32]);
    let ed_public = bytes_to_base64(&[0x22; 32]);
    let ml_public = bytes_to_base64(&[0x33; 1_312]);
    let algorithms = vec!["pq:ml-dsa-44".to_string(), "classic:ed25519".to_string()];
    let keys = [
        PayloadKeyEntryV3 { id: "pq:ml-dsa-44", public_key: &ml_public },
        PayloadKeyEntryV3 { id: "classic:ed25519", public_key: &ed_public },
    ];
    let content_hash = hash_json(0x55);
    let policy_hash = hash_json(0x66);
    let payload =
        build_signing_payload_v3(&fields(&fingerprint, &algorithms, &keys, &content_hash, &policy_hash))
            .unwrap();
    let meta = decode_map(&payload);
    let alg = meta.iter().find(|(key, _)| key == "alg").unwrap();
    assert_eq!(
        alg.1,
        Value::Array(vec![Value::Text("classic:ed25519".into()), Value::Text("pq:ml-dsa-44".into()),])
    );
    assert_eq!(algorithms[0], "pq:ml-dsa-44");
    assert_eq!(keys[0].id, "pq:ml-dsa-44");
}

#[test]
fn v3_payload_commits_previous_signature_hash_and_optional_metadata() {
    let fingerprint = bytes_to_base64(&[0x11; 32]);
    let public_key = bytes_to_base64(&[0x22; 32]);
    let algorithms = vec!["classic:ed25519".to_string()];
    let keys = [PayloadKeyEntryV3 { id: "classic:ed25519", public_key: &public_key }];
    let content_hash = hash_json(0x33);
    let policy_hash = hash_json(0x44);
    let previous_hash = hash_json(0x77);
    let mut input = fields(&fingerprint, &algorithms, &keys, &content_hash, &policy_hash);
    input.content_type = Some("application/pdf");
    input.valid_until = Some("2027-12-31T23:59:59.000Z");
    input.previous_signature_hash = Some(&previous_hash);

    let payload = build_signing_payload_v3(&input).unwrap();
    let meta = decode_map(&payload);
    assert!(meta.iter().any(|(key, value)| key == "ct" && *value == Value::Text("application/pdf".into())));
    assert!(meta
        .iter()
        .any(|(key, value)| key == "vu" && *value == Value::Text("2027-12-31T23:59:59.000Z".into())));
    assert!(meta.iter().any(|(key, _)| key == "psh"));
}

#[test]
fn v3_payload_rejects_noncanonical_identity_keys_and_mismatched_algorithm_sets() {
    let fingerprint = bytes_to_base64(&[0x11; 32]);
    let public_key = bytes_to_base64(&[0x22; 32]);
    let algorithms = vec!["classic:ed25519".to_string()];
    let key = [PayloadKeyEntryV3 { id: "classic:ed25519", public_key: &public_key }];
    let content_hash = hash_json(0x33);
    let policy_hash = hash_json(0x44);
    let mut input = fields(&fingerprint, &algorithms, &key, &content_hash, &policy_hash);
    assert!(build_signing_payload_v3(&input).is_ok());

    input.signer_id = "not-base64";
    assert!(build_signing_payload_v3(&input).is_err());

    input.signer_id = &fingerprint;
    input.keys = &[];
    assert!(build_signing_payload_v3(&input).is_err());
}
