use majik_signature::{HashAlgorithmId, HashValidator, MajikHash, MajikHashCBOR, MajikHashJSON};

const VECTORS: &[(HashAlgorithmId, &str)] = &[
    (
        HashAlgorithmId::Sha256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    ),
    (
        HashAlgorithmId::Sha384,
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
    ),
    (
        HashAlgorithmId::Sha512,
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    ),
    (
        HashAlgorithmId::Sha3_256,
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
    ),
    (
        HashAlgorithmId::Sha3_512,
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
    ),
];

#[test]
fn hash_value_matches_sha2_and_sha3_known_answer_vectors() {
    for (algorithm, expected_hex) in VECTORS {
        let hash = MajikHash::digest(b"abc", *algorithm);
        assert_eq!(hash.alg(), *algorithm);
        assert_eq!(hash.algorithm(), algorithm.name());
        assert_eq!(hash.byte_length(), algorithm.digest_length_bytes());
        assert_eq!(hash.to_hex(), *expected_hex);
        assert_eq!(hash.to_json().alg, algorithm.as_str());
        assert_eq!(hash.to_json().hash, *expected_hex);
    }
}

#[test]
fn hash_value_round_trips_canonical_json_and_cbor_byte_strings() {
    let original = MajikHash::digest(&[0, 1, 2, 3, 254, 255], HashAlgorithmId::Sha3_512);

    let json = original.to_json();
    assert_eq!(MajikHash::from_json(&json).unwrap(), original);

    let cbor = original.to_cbor();
    assert_eq!(cbor.hash, original.to_bytes());
    assert_eq!(MajikHash::from_cbor(&cbor).unwrap(), original);

    let mut exposed_cbor = cbor;
    exposed_cbor.hash.fill(0);
    assert_eq!(MajikHash::from_cbor(&original.to_cbor()).unwrap(), original);
}

#[test]
fn hash_base64_is_an_explicit_canonical_compatibility_representation() {
    let original = MajikHash::digest(b"legacy", HashAlgorithmId::Sha256);
    let json_base64 = original.to_json_base64();

    assert_eq!(json_base64.alg, original.alg().as_str());
    assert_eq!(json_base64.hash, original.to_base64());
    assert_eq!(
        MajikHash::from_base64(&json_base64.hash, HashAlgorithmId::Sha256).unwrap(),
        original
    );
    assert_eq!(
        MajikHash::from_legacy_base64(&json_base64.hash, HashAlgorithmId::Sha256).unwrap(),
        original
    );

    assert!(MajikHash::from_base64("not base64", HashAlgorithmId::Sha256).is_err());
    assert!(MajikHash::from_base64(
        &(json_base64.hash.clone() + "="),
        HashAlgorithmId::Sha256
    )
    .is_err());
}

#[test]
fn hash_legacy_hex_accepts_uppercase_and_an_explicit_zero_x_prefix() {
    let original = MajikHash::digest(b"legacy", HashAlgorithmId::Sha256);
    let legacy = format!("0x{}", original.to_hex().to_uppercase());

    assert_eq!(
        MajikHash::from_legacy_hex(&legacy, HashAlgorithmId::Sha256).unwrap(),
        original
    );
    assert_eq!(
        MajikHash::from_hex(&original.to_hex().to_uppercase(), HashAlgorithmId::Sha256).unwrap(),
        original
    );
    assert!(MajikHash::from_hex("00", HashAlgorithmId::Sha256).is_err());
}

#[test]
fn hash_json_requires_a_registered_algorithm_and_canonical_lowercase_hex() {
    let original = MajikHash::digest(b"abc", HashAlgorithmId::Sha256);
    let noncanonical = MajikHashJSON {
        alg: HashAlgorithmId::Sha256.as_str().to_string(),
        hash: original.to_hex().to_uppercase(),
    };
    assert!(MajikHash::from_json(&noncanonical).is_err());

    let non_namespaced = MajikHashJSON { alg: "SHA-256".into(), hash: original.to_hex() };
    assert!(MajikHash::from_json(&non_namespaced).is_err());
    assert!(HashValidator::get_handler("hash:unknown").is_err());

    let malformed_cbor = MajikHashCBOR {
        alg: HashAlgorithmId::Sha256.as_str().into(),
        hash: vec![0; 31],
    };
    assert!(MajikHash::from_cbor(&malformed_cbor).is_err());
}

#[test]
fn hash_bytes_are_defensive_copies_and_algorithm_identity_is_part_of_equality() {
    let original = MajikHash::digest(b"immutable", HashAlgorithmId::Sha256);
    let mut exposed = original.to_bytes();
    exposed.fill(0);

    assert_eq!(original, MajikHash::digest(b"immutable", HashAlgorithmId::Sha256));
    assert_ne!(
        original,
        MajikHash::digest(b"immutable", HashAlgorithmId::Sha3_256)
    );
}

#[test]
fn hash_writer_matches_one_shot_digest_and_rejects_use_after_finalization() {
    let mut writer = MajikHash::create_writer(HashAlgorithmId::Sha3_512);
    writer.update(b"a").unwrap();
    writer.update(b"").unwrap();
    writer.update(b"bc").unwrap();

    let streamed = writer.digest().unwrap();
    assert_eq!(streamed, MajikHash::digest(b"abc", HashAlgorithmId::Sha3_512));
    assert!(writer.update(&[1]).unwrap_err().to_string().contains("finalized"));
    assert!(writer.digest().unwrap_err().to_string().contains("finalized"));
}
