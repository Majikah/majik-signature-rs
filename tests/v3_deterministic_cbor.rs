use majik_signature::core::cbor::deterministic::{
    decode_deterministic_cbor, encode_deterministic_cbor, DeterministicCborValue as Value,
};

#[test]
fn integer_and_length_heads_use_shortest_encodings() {
    let cases = [
        (Value::Integer(0), vec![0x00]),
        (Value::Integer(23), vec![0x17]),
        (Value::Integer(24), vec![0x18, 0x18]),
        (Value::Integer(255), vec![0x18, 0xff]),
        (Value::Integer(256), vec![0x19, 0x01, 0x00]),
        (Value::Integer(-1), vec![0x20]),
        (Value::Integer(-25), vec![0x38, 0x18]),
        (Value::Text("a".into()), vec![0x61, b'a']),
        (Value::Bytes(vec![0x00, 0xff]), vec![0x42, 0x00, 0xff]),
        (Value::Bool(false), vec![0xf4]),
        (Value::Bool(true), vec![0xf5]),
        (Value::Null, vec![0xf6]),
    ];

    for (value, expected) in cases {
        assert_eq!(encode_deterministic_cbor(&value).unwrap(), expected);
        assert_eq!(decode_deterministic_cbor(&expected).unwrap(), value);
    }
}

#[test]
fn maps_sort_keys_by_encoded_length_then_bytewise_order() {
    let value = Value::Map(vec![
        ("aa".into(), Value::Integer(3)),
        ("b".into(), Value::Integer(2)),
        ("a".into(), Value::Integer(1)),
    ]);
    // "a" and "b" are the same encoded length; then "aa".
    let expected = vec![0xa3, 0x61, b'a', 0x01, 0x61, b'b', 0x02, 0x62, b'a', b'a', 0x03];
    assert_eq!(encode_deterministic_cbor(&value).unwrap(), expected);
    assert_eq!(
        decode_deterministic_cbor(&expected).unwrap(),
        Value::Map(vec![
            ("a".into(), Value::Integer(1)),
            ("b".into(), Value::Integer(2)),
            ("aa".into(), Value::Integer(3)),
        ])
    );
}

#[test]
fn nested_arrays_and_maps_round_trip_deterministically() {
    let value = Value::Map(vec![
        (
            "payload".into(),
            Value::Array(vec![
                Value::Integer(3),
                Value::Text("majik".into()),
                Value::Bytes(vec![1, 2, 3]),
                Value::Bool(true),
                Value::Null,
            ]),
        ),
        ("version".into(), Value::Integer(3)),
    ]);
    let encoded = encode_deterministic_cbor(&value).unwrap();
    assert_eq!(decode_deterministic_cbor(&encoded).unwrap(), value);
    assert_eq!(encode_deterministic_cbor(&decode_deterministic_cbor(&encoded).unwrap()).unwrap(), encoded);
}

#[test]
fn decoder_rejects_indefinite_tags_floats_non_shortest_and_trailing_items() {
    let malformed: &[&[u8]] = &[
        &[0x18, 0x01],                   // non-shortest integer
        &[0x19, 0x00, 0xff],             // non-shortest uint16
        &[0x5f, 0xff],                   // indefinite byte string
        &[0x7f, 0xff],                   // indefinite text string
        &[0x9f, 0xff],                   // indefinite array
        &[0xbf, 0xff],                   // indefinite map
        &[0xc0, 0x00],                   // semantic tag
        &[0xf9, 0x00, 0x00],             // float16
        &[0xfa, 0, 0, 0, 0],             // float32
        &[0xfb, 0, 0, 0, 0, 0, 0, 0, 0], // float64
        &[0x00, 0x00],                   // trailing second data item
        &[0xff],                         // top-level break
    ];

    for bytes in malformed {
        assert!(decode_deterministic_cbor(bytes).is_err(), "accepted {bytes:02x?}");
    }
}

#[test]
fn decoder_rejects_malformed_utf8_duplicate_and_non_text_map_keys() {
    assert!(decode_deterministic_cbor(&[0x61, 0xff]).is_err());
    assert!(decode_deterministic_cbor(&[0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02]).is_err());
    assert!(decode_deterministic_cbor(&[0xa1, 0x01, 0x02]).is_err());
}

#[test]
fn decoder_rejects_noncanonical_map_key_order() {
    let noncanonical = [0xa2, 0x61, b'b', 0x01, 0x61, b'a', 0x02];
    assert!(decode_deterministic_cbor(&noncanonical).is_err());
}

#[test]
fn depth_and_container_limits_are_enforced() {
    let deep = (0..34).fold(Value::Null, |inner, _| Value::Array(vec![inner]));
    assert!(encode_deterministic_cbor(&deep).is_err());

    // The V3 profile permits at most 100,000 total CBOR nodes. The root
    // array is one node, so 99,999 null children are exactly at the limit.
    let at_limit = Value::Array(vec![Value::Null; 99_999]);
    let encoded_at_limit = encode_deterministic_cbor(&at_limit).unwrap();
    assert_eq!(decode_deterministic_cbor(&encoded_at_limit).unwrap(), at_limit);

    // One more child would create 100,001 nodes and must be rejected.
    let too_many = Value::Array(vec![Value::Null; 100_000]);
    assert!(encode_deterministic_cbor(&too_many).is_err());

    // A definite-length array declaring 100,000 children is rejected from its
    // header alone because the root consumes one of the 100,000 node slots.
    let oversized_array_header = [0x9a, 0x00, 0x01, 0x86, 0xa0];
    assert!(decode_deterministic_cbor(&oversized_array_header).is_err());
}

#[test]
fn duplicate_map_keys_are_rejected_before_serialization() {
    let duplicate = Value::Map(vec![("same".into(), Value::Integer(1)), ("same".into(), Value::Integer(2))]);
    assert!(encode_deterministic_cbor(&duplicate).is_err());
}

#[test]
fn safe_integer_range_matches_the_typescript_v3_profile() {
    let maximum = 9_007_199_254_740_991i64;
    for integer in [maximum, -maximum] {
        let value = Value::Integer(integer);
        let encoded = encode_deterministic_cbor(&value).unwrap();
        assert_eq!(decode_deterministic_cbor(&encoded).unwrap(), value);
    }
    assert!(encode_deterministic_cbor(&Value::Integer(maximum + 1)).is_err());
    assert!(encode_deterministic_cbor(&Value::Integer(-maximum - 1)).is_err());

    // 2^53 is outside JavaScript's interoperable safe-integer range.
    assert!(decode_deterministic_cbor(&[0x1b, 0x00, 0x20, 0, 0, 0, 0, 0, 0]).is_err());
}

#[test]
fn global_item_budget_counts_map_keys_and_values() {
    let too_many_array_nodes = Value::Array(vec![Value::Null; 100_000]);
    assert!(encode_deterministic_cbor(&too_many_array_nodes).is_err());

    let too_many_map_nodes =
        Value::Map((0..50_000).map(|index| (format!("k{index}"), Value::Null)).collect());
    assert!(encode_deterministic_cbor(&too_many_map_nodes).is_err());
}
