use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions};
use majik_signature::{
    ExpectedSignerV2, HashAlgorithmId, MajikHash, MajikSignatureRecordV2, SignOptionsV2,
    SignatureHandlerRegistry, DEFAULT_SIGNATURE_ALGORITHMS,
};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSPHRASE: &str = "V2ProtocolParityTestPassphrase123!";

fn create_key() -> MajikKey {
    create_key_with(Vec::new())
}

fn create_key_with(keys: Vec<KeyId>) -> MajikKey {
    let options = MajikKeyCreateOptions {
        keys,
        ..MajikKeyCreateOptions::default()
    };
    MajikKey::create(MNEMONIC, PASSPHRASE, Some("V2 protocol tests"), &options).unwrap()
}

#[test]
fn hash_registry_and_canonical_hex_are_algorithm_agile() {
    let hash = MajikHash::digest(b"abc", HashAlgorithmId::Sha256);
    assert_eq!(hash.alg().as_str(), "hash:sha-256");
    assert_eq!(hash.to_hex(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(MajikHash::from_json(&hash.to_json()).unwrap(), hash);

    let sha3 = MajikHash::digest(b"abc", HashAlgorithmId::Sha3_256);
    assert_eq!(sha3.alg(), HashAlgorithmId::Sha3_256);
    assert_ne!(sha3, hash);
    assert_eq!(MajikHash::algorithms().len(), 5);
}

#[test]
fn incremental_hash_writer_matches_one_shot_and_finalizes_once() {
    let mut writer = MajikHash::create_writer(HashAlgorithmId::Sha512);
    writer.update(b"a").unwrap();
    writer.update(b"b").unwrap();
    writer.update(b"c").unwrap();

    let incremental = writer.finalize().unwrap();
    let one_shot = MajikHash::digest(b"abc", HashAlgorithmId::Sha512);
    assert_eq!(incremental, one_shot);
    assert!(writer.finalize().is_err());
}

#[test]
fn default_v2_signature_is_hybrid_and_verifies_against_trusted_keys() {
    let key = create_key();
    let content = b"Majik Signature V2 cross-language protocol test";
    let record = MajikSignatureRecordV2::sign(content, &key, None).unwrap();
    let json = record.to_json();

    assert_eq!(json.version, 2);
    assert_eq!(json.payload_version, 2);
    assert_eq!(
        record.algorithms(),
        DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| id.to_string()).collect::<Vec<_>>()
    );
    assert_eq!(SignatureHandlerRegistry::list().len(), 16);

    let trusted =
        ExpectedSignerV2::from_majik_key(&key, &DEFAULT_SIGNATURE_ALGORITHMS.map(str::to_string)).unwrap();
    let result = record.verify(content, &trusted, None).unwrap();
    assert!(result.valid, "{:?}", result.reason);
}

#[test]
fn v2_verification_rejects_tampered_content_and_untrusted_key_sets() {
    let key = create_key();
    let content = b"original content";
    let record = MajikSignatureRecordV2::sign(content, &key, None).unwrap();
    let trusted =
        ExpectedSignerV2::from_majik_key(&key, &DEFAULT_SIGNATURE_ALGORITHMS.map(str::to_string)).unwrap();

    let tampered = record.verify(b"changed content", &trusted, None).unwrap();
    assert!(!tampered.valid);

    let mut wrong_trust = trusted;
    wrong_trust.keys[0].public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into();
    let untrusted = record.verify(content, &wrong_trust, None).unwrap();
    assert!(!untrusted.valid);
}

#[test]
fn ml_dsa_44_65_and_all_slh_dsa_variants_are_registered() {
    let slh_algorithms = [
        "pq:slh-dsa-sha2-128s",
        "pq:slh-dsa-sha2-128f",
        "pq:slh-dsa-sha2-192s",
        "pq:slh-dsa-sha2-192f",
        "pq:slh-dsa-sha2-256s",
        "pq:slh-dsa-sha2-256f",
        "pq:slh-dsa-shake-128s",
        "pq:slh-dsa-shake-128f",
        "pq:slh-dsa-shake-192s",
        "pq:slh-dsa-shake-192f",
        "pq:slh-dsa-shake-256s",
        "pq:slh-dsa-shake-256f",
    ];
    let requested = slh_algorithms.iter().map(|id| (*id).to_string()).collect::<Vec<_>>();
    assert_eq!(SignatureHandlerRegistry::resolve(&requested).unwrap().len(), 12);
    assert!(SignatureHandlerRegistry::get("pq:ml-dsa-44").is_some());
    assert!(SignatureHandlerRegistry::get("pq:ml-dsa-65").is_some());

    let slh_128f = SignatureHandlerRegistry::require("pq:slh-dsa-sha2-128f").unwrap();
    assert_eq!(slh_128f.public_key_bytes, 32);
    assert_eq!(slh_128f.private_key_bytes, 64);
    assert_eq!(slh_128f.signature_bytes, 17_088);
}

#[test]
fn ml_dsa_and_slh_dsa_v2_records_sign_and_verify() {
    let key = create_key_with(vec![
        KeyId::MlDsa44,
        KeyId::MlDsa65,
        KeyId::SlhDsaSha2_128f,
    ]);
    let content = b"ML-DSA and SLH-DSA algorithm agility";
    let algorithms = vec![
        "pq:ml-dsa-44".to_string(),
        "pq:ml-dsa-65".to_string(),
        "pq:slh-dsa-sha2-128f".to_string(),
    ];
    let options = SignOptionsV2 {
        algorithms: Some(algorithms.clone()),
        ..SignOptionsV2::default()
    };
    let record = MajikSignatureRecordV2::sign(content, &key, Some(&options)).unwrap();
    assert_eq!(record.algorithms(), algorithms);

    let trusted = ExpectedSignerV2::from_majik_key(&key, &algorithms).unwrap();
    let result = record.verify(content, &trusted, None).unwrap();
    assert!(result.valid, "{:?}", result.reason);
}

#[test]
fn unsupported_algorithms_fail_closed_without_fallback() {
    // Round-3 Falcon remains deliberately unsupported in this Rust build.
    let unsupported = vec!["pq:falcon-512".to_string()];
    assert!(SignatureHandlerRegistry::resolve(&unsupported).is_err());

    let explicit_empty = Some(SignOptionsV2 { algorithms: Some(Vec::new()), ..Default::default() });
    let key = create_key();
    assert!(MajikSignatureRecordV2::sign(b"content", &key, explicit_empty.as_ref()).is_err());
}
