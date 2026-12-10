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
    let options = MajikKeyCreateOptions { keys, ..MajikKeyCreateOptions::default() };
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
    assert_eq!(SignatureHandlerRegistry::list().len(), 18);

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
    let key = create_key_with(vec![KeyId::MlDsa44, KeyId::MlDsa65, KeyId::SlhDsaSha2_128f]);
    let content = b"ML-DSA and SLH-DSA algorithm agility";
    let algorithms =
        vec!["pq:ml-dsa-44".to_string(), "pq:ml-dsa-65".to_string(), "pq:slh-dsa-sha2-128f".to_string()];
    let options = SignOptionsV2 { algorithms: Some(algorithms.clone()), ..SignOptionsV2::default() };
    let record = MajikSignatureRecordV2::sign(content, &key, Some(&options)).unwrap();
    assert_eq!(record.algorithms(), algorithms);

    let trusted = ExpectedSignerV2::from_majik_key(&key, &algorithms).unwrap();
    let result = record.verify(content, &trusted, None).unwrap();
    assert!(result.valid, "{:?}", result.reason);
}

#[test]
fn falcon_round3_is_supported_but_is_not_added_to_the_default_profile() {
    assert_eq!(DEFAULT_SIGNATURE_ALGORITHMS, ["classic:ed25519", "pq:ml-dsa-87"]);
    assert_eq!(
        SignatureHandlerRegistry::resolve(&["pq:falcon-512".to_string()]).unwrap(),
        vec!["pq:falcon-512"]
    );
    assert_eq!(
        SignatureHandlerRegistry::resolve(&["pq:falcon-1024".to_string()]).unwrap(),
        vec!["pq:falcon-1024"]
    );

    // FN-DSA is a different identifier and must not be used as a fallback.
    assert!(SignatureHandlerRegistry::resolve(&["pq:fn-dsa-512".to_string()]).is_err());
    assert!(SignatureHandlerRegistry::resolve(&["pq:fn-dsa-1024".to_string()]).is_err());

    let explicit_empty = Some(SignOptionsV2 { algorithms: Some(Vec::new()), ..Default::default() });
    let key = create_key();
    assert!(MajikSignatureRecordV2::sign(b"content", &key, explicit_empty.as_ref()).is_err());
}

#[test]
fn v2_tsa_supports_content_and_signature_scope_with_explicit_trust() {
    use majik_signature::protocol::v1::types::TsaDigestScope;
    use majik_signature::protocol::v2::types::{SignTsaOptionsV2, TsaIdentityV2};

    let signer_key = create_key();
    let tsa_key = create_key();
    let content = b"V2 TSA cross-language payload";
    let signature = MajikSignatureRecordV2::sign(content, &signer_key, None).unwrap();
    let tsa_trust =
        ExpectedSignerV2::from_majik_key(&tsa_key, &DEFAULT_SIGNATURE_ALGORITHMS.map(str::to_string))
            .unwrap();
    let identity =
        TsaIdentityV2 { id: "test-tsa".into(), signer_fingerprint: tsa_key.fingerprint().to_string() };
    let token_options = SignTsaOptionsV2 {
        timestamp: Some("2026-12-09T00:00:00.000Z".into()),
        nonce: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
        id: Some("tsa-token-v2-test".into()),
        ..Default::default()
    };

    let content_request = signature.build_tsa_request_payload(Some(TsaDigestScope::Content), None).unwrap();
    let content_token =
        MajikSignatureRecordV2::sign_tsa(&content_request, &tsa_key, identity.clone(), Some(&token_options))
            .unwrap();
    let content_attested = signature.with_tsa(content_token, Some(&tsa_trust)).unwrap();
    let trusted_result = content_attested.verify_tsa(Some(&tsa_trust)).unwrap();
    assert!(trusted_result.valid, "{:?}", trusted_result.reason);
    assert!(trusted_result.trusted);
    let self_consistent = content_attested.verify_tsa(None).unwrap();
    assert!(self_consistent.valid, "{:?}", self_consistent.reason);
    assert!(!self_consistent.trusted);

    let signature_request =
        signature.build_tsa_request_payload(Some(TsaDigestScope::Signature), None).unwrap();
    let signature_token =
        MajikSignatureRecordV2::sign_tsa(&signature_request, &tsa_key, identity, Some(&token_options))
            .unwrap();
    let signature_attested = signature.with_tsa(signature_token, Some(&tsa_trust)).unwrap();
    let signature_result = signature_attested.verify_tsa(Some(&tsa_trust)).unwrap();
    assert!(signature_result.valid, "{:?}", signature_result.reason);
    assert_eq!(
        signature_result.digest.as_ref().and_then(|digest| digest.scope),
        Some(TsaDigestScope::Signature)
    );

    let mut tampered_json = signature_attested.to_json();
    let tsa = tampered_json.tsa.as_mut().unwrap();
    tsa.payload.digest.hash.hash = "00".repeat(32);
    let tampered = MajikSignatureRecordV2::from_json(tampered_json).unwrap();
    let tampered_result = tampered.verify_tsa(Some(&tsa_trust)).unwrap();
    assert!(!tampered_result.valid);

    let encoded = signature_attested.to_cbor().unwrap();
    let decoded = MajikSignatureRecordV2::from_cbor(&encoded).unwrap();
    assert_eq!(decoded.to_json(), signature_attested.to_json());
    let decoded_tsa = decoded.verify_tsa(Some(&tsa_trust)).unwrap();
    assert!(decoded_tsa.valid, "{:?}", decoded_tsa.reason);
}

#[test]
fn v2_envelope_revision_chain_seal_and_anchor_commitments_are_verified() {
    use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2;
    use majik_signature::protocol::v2::types::{ChainAnchorV2, FileVersionV2Input};
    use majik_signature::MajikChainAnchorStatus;

    let key = create_key();
    let signer_id = key.fingerprint().to_string();
    let content = b"V2 envelope revision and seal test";
    let record = MajikSignatureRecordV2::sign(content, &key, None).unwrap();
    let envelope = MajikSignatureEnvelopeV2::empty().with_signature(&record).unwrap();

    let first = envelope
        .with_file_version(FileVersionV2Input {
            version: 1,
            timestamp: "2026-12-09T00:00:00.000Z".into(),
            content_hash: MajikHash::digest(b"revision one", HashAlgorithmId::Sha256).to_json(),
            previous_version_hash: None,
            created_by: Some(signer_id.clone()),
            message: Some("initial revision".into()),
        })
        .unwrap();
    let first_entry = first.to_json().file_versions.unwrap()[0].clone();
    let first_link =
        MajikSignatureEnvelopeV2::hash_file_version_entry(&first_entry, Some(HashAlgorithmId::Sha3_512))
            .unwrap();

    let second = first
        .with_file_version(FileVersionV2Input {
            version: 2,
            timestamp: "2026-12-09T00:01:00.000Z".into(),
            content_hash: MajikHash::digest(b"revision two", HashAlgorithmId::Sha256).to_json(),
            previous_version_hash: Some(first_link.to_json()),
            created_by: Some(signer_id.clone()),
            message: Some("updated revision".into()),
        })
        .unwrap();
    assert!(second.verify_version_chain_integrity().valid);

    let sealed =
        second.with_seal(&signer_id, "2026-12-09T00:02:00.000Z", Some(HashAlgorithmId::Sha3_512)).unwrap();
    assert!(sealed.verify_seal().valid);

    let seal = sealed.to_json().seal.unwrap();
    let correct_anchor = ChainAnchorV2 {
        version: 2,
        id: "anchor-test-1".into(),
        chain: "solana".into(),
        network: "devnet".into(),
        digest: seal.hash.clone(),
        memo: format!("majik-notary-v-1:{}", seal.hash.hash),
        tx_signature: "test-transaction-signature".into(),
        slot: None,
        block_time: None,
        confirmed_at: None,
        status: MajikChainAnchorStatus::Pending,
    };
    let mut mismatched_anchor = correct_anchor.clone();
    mismatched_anchor.digest.hash = "00".repeat(64);
    let mismatch_error = sealed.with_chain_anchor(mismatched_anchor).unwrap_err();
    assert!(mismatch_error.to_string().contains("does not match the current seal"));

    let anchored = sealed.with_chain_anchor(correct_anchor.clone()).unwrap();
    assert_eq!(anchored.to_json().chain_anchors.as_ref().unwrap().len(), 1);
    assert_eq!(
        anchored.to_json().chain_anchors.as_ref().unwrap()[0].tx_signature,
        "test-transaction-signature"
    );

    let replacement_anchor =
        ChainAnchorV2 { tx_signature: "replacement-transaction-signature".into(), ..correct_anchor };
    let reanchored = anchored.with_chain_anchor(replacement_anchor).unwrap();
    assert_eq!(anchored.to_json().chain_anchors.as_ref().unwrap().len(), 1);
    assert_eq!(reanchored.to_json().chain_anchors.as_ref().unwrap().len(), 1);
    assert_eq!(
        reanchored.to_json().chain_anchors.as_ref().unwrap()[0].tx_signature,
        "replacement-transaction-signature"
    );

    let mut tampered_json = sealed.to_json();
    tampered_json.seal.as_mut().unwrap().hash.hash = "00".repeat(64);
    let tampered = MajikSignatureEnvelopeV2::from_json(tampered_json).unwrap();
    assert!(!tampered.verify_seal().valid);
}

#[test]
fn v2_envelope_rejects_a_broken_revision_link() {
    use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2;
    use majik_signature::protocol::v2::types::FileVersionV2Input;

    let key = create_key();
    let signer_id = key.fingerprint().to_string();
    let empty = MajikSignatureEnvelopeV2::empty();
    let first = empty
        .with_file_version(FileVersionV2Input {
            version: 1,
            timestamp: "2026-12-09T00:00:00.000Z".into(),
            content_hash: MajikHash::digest(b"one", HashAlgorithmId::Sha256).to_json(),
            previous_version_hash: None,
            created_by: Some(signer_id.clone()),
            message: None,
        })
        .unwrap();
    let error = first
        .with_file_version(FileVersionV2Input {
            version: 2,
            timestamp: "2026-12-09T00:01:00.000Z".into(),
            content_hash: MajikHash::digest(b"two", HashAlgorithmId::Sha256).to_json(),
            previous_version_hash: Some(
                MajikHash::digest(b"not the previous record", HashAlgorithmId::Sha256).to_json(),
            ),
            created_by: Some(signer_id),
            message: None,
        })
        .unwrap_err();
    assert!(error.to_string().contains("does not link"));
}

#[test]
fn v2_tsa_preserves_independent_content_signature_and_token_hash_algorithms() {
    use majik_signature::protocol::v1::types::TsaDigestScope;
    use majik_signature::protocol::v2::types::{SignTsaOptionsV2, TsaIdentityV2};

    let signer_key = create_key();
    let tsa_key = create_key();
    let content = b"V2 TSA selected digest algorithms";
    let subject_options =
        SignOptionsV2 { hash_algorithm: Some(HashAlgorithmId::Sha3_512), ..SignOptionsV2::default() };
    let subject = MajikSignatureRecordV2::sign(content, &signer_key, Some(&subject_options)).unwrap();
    let tsa_trust =
        ExpectedSignerV2::from_majik_key(&tsa_key, &DEFAULT_SIGNATURE_ALGORITHMS.map(str::to_string))
            .unwrap();
    let identity = TsaIdentityV2 {
        id: "selected-algorithm-tsa".into(),
        signer_fingerprint: tsa_key.fingerprint().to_string(),
    };
    let tsa_options = SignTsaOptionsV2 {
        timestamp: Some("2026-12-10T00:00:00.000Z".into()),
        hash_algorithm: Some(HashAlgorithmId::Sha3_256),
        ..SignTsaOptionsV2::default()
    };

    let content_request = subject.build_tsa_request_payload(Some(TsaDigestScope::Content), None).unwrap();
    assert_eq!(content_request.digest.hash.alg, HashAlgorithmId::Sha3_512.as_str());

    let content_token =
        MajikSignatureRecordV2::sign_tsa(&content_request, &tsa_key, identity.clone(), Some(&tsa_options))
            .unwrap();
    assert_eq!(content_token.payload.digest.hash.alg, HashAlgorithmId::Sha3_512.as_str());
    assert_eq!(content_token.signature.content_hash.alg, HashAlgorithmId::Sha3_256.as_str());

    let content_attested = subject.with_tsa(content_token, Some(&tsa_trust)).unwrap();
    let content_result = content_attested.verify_tsa(Some(&tsa_trust)).unwrap();
    assert!(content_result.valid, "{:?}", content_result.reason);
    assert!(content_result.trusted);

    let signature_request = subject
        .build_tsa_request_payload(Some(TsaDigestScope::Signature), Some(HashAlgorithmId::Sha384))
        .unwrap();
    assert_eq!(signature_request.digest.hash.alg, HashAlgorithmId::Sha384.as_str());

    let signature_token =
        MajikSignatureRecordV2::sign_tsa(&signature_request, &tsa_key, identity, Some(&tsa_options)).unwrap();
    assert_eq!(signature_token.payload.digest.hash.alg, HashAlgorithmId::Sha384.as_str());
    assert_eq!(signature_token.signature.content_hash.alg, HashAlgorithmId::Sha3_256.as_str());

    let signature_attested = subject.with_tsa(signature_token, Some(&tsa_trust)).unwrap();
    let signature_result = signature_attested.verify_tsa(Some(&tsa_trust)).unwrap();
    assert!(signature_result.valid, "{:?}", signature_result.reason);
    assert!(signature_result.trusted);

    let encoded = signature_attested.to_cbor().unwrap();
    let decoded = MajikSignatureRecordV2::from_cbor(&encoded).unwrap();
    let round_trip = decoded.verify_tsa(Some(&tsa_trust)).unwrap();
    assert!(round_trip.valid, "{:?}", round_trip.reason);
    assert_eq!(round_trip.digest.unwrap().hash.alg, HashAlgorithmId::Sha384.as_str());
}

#[test]
fn v2_tsa_nonce_timestamp_and_identity_inputs_are_bounded_and_canonical() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use majik_signature::protocol::v1::types::TsaDigestScope;
    use majik_signature::protocol::v2::types::{SignTsaOptionsV2, TsaIdentityV2};

    let signer_key = create_key();
    // Use a different valid BIP-39 mnemonic: create_key() deliberately returns
    // the same deterministic mnemonic-derived key in this integration-test module.
    const TSA_MNEMONIC: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let tsa_key = MajikKey::create(
        TSA_MNEMONIC,
        PASSPHRASE,
        Some("Distinct TSA protocol test key"),
        &MajikKeyCreateOptions::default(),
    )
    .unwrap();
    assert_ne!(signer_key.fingerprint(), tsa_key.fingerprint());
    let subject = MajikSignatureRecordV2::sign(b"TSA validation matrix", &signer_key, None).unwrap();
    let request = subject.build_tsa_request_payload(Some(TsaDigestScope::Content), None).unwrap();
    let identity =
        TsaIdentityV2 { id: "bounded-tsa".into(), signer_fingerprint: tsa_key.fingerprint().to_string() };

    let generated = MajikSignatureRecordV2::sign_tsa(&request, &tsa_key, identity.clone(), None).unwrap();
    let decoded_nonce = B64.decode(&generated.payload.nonce).unwrap();
    assert_eq!(decoded_nonce.len(), 32);
    assert_eq!(B64.encode(&decoded_nonce), generated.payload.nonce);

    let invalid_nonces = ["!not-base64".to_string(), "AA==".to_string(), {
        let mut value = B64.encode([0_u8; 32]).into_bytes();
        let last_data_byte = value.len() - 2;
        value[last_data_byte] = b'B';
        String::from_utf8(value).unwrap()
    }];
    for nonce in invalid_nonces {
        let options = SignTsaOptionsV2 { nonce: Some(nonce), ..SignTsaOptionsV2::default() };
        let error = MajikSignatureRecordV2::sign_tsa(&request, &tsa_key, identity.clone(), Some(&options))
            .unwrap_err();
        assert_eq!(error.field(), Some("nonce"));
    }

    let bad_timestamp = SignTsaOptionsV2 {
        timestamp: Some("2026-02-30T00:00:00.000Z".into()),
        ..SignTsaOptionsV2::default()
    };
    let error = MajikSignatureRecordV2::sign_tsa(&request, &tsa_key, identity.clone(), Some(&bad_timestamp))
        .unwrap_err();
    assert_eq!(error.field(), Some("timestamp"));

    let blank_id = SignTsaOptionsV2 { id: Some("  ".into()), ..SignTsaOptionsV2::default() };
    let error =
        MajikSignatureRecordV2::sign_tsa(&request, &tsa_key, identity.clone(), Some(&blank_id)).unwrap_err();
    assert_eq!(error.field(), Some("id"));

    let oversized_id = SignTsaOptionsV2 { id: Some("x".repeat(4096)), ..SignTsaOptionsV2::default() };
    let error = MajikSignatureRecordV2::sign_tsa(&request, &tsa_key, identity.clone(), Some(&oversized_id))
        .unwrap_err();
    assert_eq!(error.field(), Some("id"));

    let blank_identity =
        TsaIdentityV2 { id: " ".into(), signer_fingerprint: tsa_key.fingerprint().to_string() };
    let error = MajikSignatureRecordV2::sign_tsa(&request, &tsa_key, blank_identity, None).unwrap_err();
    assert_eq!(error.field(), Some("tsa"));

    let mismatched_identity =
        TsaIdentityV2 { id: "valid-id".into(), signer_fingerprint: signer_key.fingerprint().to_string() };
    let error = MajikSignatureRecordV2::sign_tsa(&request, &tsa_key, mismatched_identity, None).unwrap_err();
    assert_eq!(error.field(), Some("tsa"));
}

#[test]
fn signature_valid_until_is_inclusive_and_expires_after_the_boundary() {
    let key = create_key();
    let algorithms = DEFAULT_SIGNATURE_ALGORITHMS.map(str::to_string);
    let trusted = ExpectedSignerV2::from_majik_key(&key, &algorithms).unwrap();
    let valid_until = "2030-01-01T00:00:00.000Z";
    let record = MajikSignatureRecordV2::sign(
        b"V2 validUntil inclusive-boundary fixture",
        &key,
        Some(&SignOptionsV2 {
            timestamp: Some("2026-12-10T00:00:00.000Z".into()),
            valid_until: Some(valid_until.into()),
            ..SignOptionsV2::default()
        }),
    )
    .unwrap();

    let before: jiff::Timestamp = "2029-12-31T23:59:59.999Z".parse().unwrap();
    let exact: jiff::Timestamp = valid_until.parse().unwrap();
    let after: jiff::Timestamp = "2030-01-01T00:00:00.001Z".parse().unwrap();

    let before_result =
        record.verify(b"V2 validUntil inclusive-boundary fixture", &trusted, Some(before)).unwrap();
    assert!(before_result.valid);
    assert_eq!(before_result.expired, Some(false));

    let exact_result =
        record.verify(b"V2 validUntil inclusive-boundary fixture", &trusted, Some(exact)).unwrap();
    assert!(exact_result.valid, "validUntil is inclusive at its exact timestamp");
    assert_eq!(exact_result.expired, Some(false));

    let after_result =
        record.verify(b"V2 validUntil inclusive-boundary fixture", &trusted, Some(after)).unwrap();
    assert!(!after_result.valid);
    assert_eq!(after_result.expired, Some(true));
    assert!(after_result.reason.as_deref().is_some_and(|reason| reason.contains(valid_until)));
}

#[test]
fn tsa_nonces_are_unique_and_nested_timestamp_records_are_bounded() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use majik_signature::protocol::v1::types::TsaDigestScope;
    use majik_signature::protocol::v2::types::TsaIdentityV2;

    const TSA_MNEMONIC: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let signer_key = create_key();
    let tsa_key = MajikKey::create(
        TSA_MNEMONIC,
        PASSPHRASE,
        Some("TSA nonce and nesting test key"),
        &MajikKeyCreateOptions::default(),
    )
    .unwrap();
    assert_ne!(signer_key.fingerprint(), tsa_key.fingerprint());

    let subject = MajikSignatureRecordV2::sign(
        b"TSA nonce uniqueness and nested attestation limits",
        &signer_key,
        None,
    )
    .unwrap();
    let request = subject.build_tsa_request_payload(Some(TsaDigestScope::Content), None).unwrap();
    let identity = TsaIdentityV2 {
        id: "tsa-nonce-uniqueness".into(),
        signer_fingerprint: tsa_key.fingerprint().to_string(),
    };

    let first = MajikSignatureRecordV2::sign_tsa(&request, &tsa_key, identity.clone(), None).unwrap();
    let second = MajikSignatureRecordV2::sign_tsa(&request, &tsa_key, identity, None).unwrap();
    assert_ne!(first.payload.nonce, second.payload.nonce);
    assert_ne!(first.id, second.id);
    assert_eq!(B64.decode(&first.payload.nonce).unwrap().len(), 32);
    assert_eq!(B64.decode(&second.payload.nonce).unwrap().len(), 32);

    let trust = ExpectedSignerV2::from_majik_key(&tsa_key, &DEFAULT_SIGNATURE_ALGORITHMS.map(str::to_string))
        .unwrap();
    let attested = subject.with_tsa(first.clone(), Some(&trust)).unwrap();
    let replacement = attested.with_tsa(second, Some(&trust)).unwrap_err();
    assert!(replacement.to_string().contains("already attached"));

    // The nested token is structurally wrapped one level deeper per iteration.
    // Validation is bounded before callers can recurse through attacker-controlled TSA records.
    let mut nested = first;
    for _ in 0..9 {
        let mut wrapper = nested.clone();
        let mut signed_record = (*wrapper.signature).clone();
        signed_record.tsa = Some(Box::new(nested));
        wrapper.signature = Box::new(signed_record);
        nested = wrapper;
    }
    let mut record = subject.to_json();
    record.tsa = Some(Box::new(nested));
    let error = MajikSignatureRecordV2::from_json(record).unwrap_err();
    assert!(error.to_string().contains("Nested TSA signature depth"), "{error}");
}
