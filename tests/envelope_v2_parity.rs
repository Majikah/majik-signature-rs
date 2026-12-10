//! Cross-generation envelope, policy-v0, seal, revision, and algorithm-union parity.

mod common;

use common::new_key;
use majik_signature::core::hash::{bytes_to_base64, hash_content};
use majik_signature::core::constants::{MJKSIG_HEADER_LEN, MJKSIG_MAGIC_LEN};
use majik_signature::protocol::v1::envelope::MajikSignatureEnvelope as MajikSignatureEnvelopeV1;
use majik_signature::protocol::v1::signature::MajikSignature as MajikSignatureV1;
use majik_signature::protocol::v1::types::FileVersion;
use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
use majik_signature::protocol::v2::types::{ExpectedSignerV2, FileVersionV2Input, SignOptionsV2};
use majik_signature::HashAlgorithmId;
use majik_signature::DEFAULT_SIGNATURE_ALGORITHMS;

const STAMP: &str = "2026-12-10T09:30:00.000Z";

fn expected_signer(key: &majik_key::MajikKey) -> ExpectedSignerV2 {
    let algorithms = DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| (*id).to_string()).collect::<Vec<_>>();
    ExpectedSignerV2::from_majik_key(key, &algorithms).unwrap()
}

#[test]
fn v1_envelope_seal_and_revision_links_survive_v2_migration() {
    let key = new_key("legacy-envelope-seal-migration");
    let signer_id = key.fingerprint().to_string();
    let first = FileVersion {
        version: 1,
        timestamp: STAMP.into(),
        content_hash: bytes_to_base64(&hash_content(b"legacy revision one")),
        previous_version_hash: None,
        created_by: Some(signer_id.clone()),
        message: Some("initial V1 revision".into()),
    };
    let second = FileVersion {
        version: 2,
        timestamp: "2026-12-10T09:31:00.000Z".into(),
        content_hash: bytes_to_base64(&hash_content(b"legacy revision two")),
        previous_version_hash: Some(MajikSignatureEnvelopeV1::hash_file_version_entry(&first)),
        created_by: Some(signer_id.clone()),
        message: Some("second V1 revision".into()),
    };

    let legacy_signature = MajikSignatureV1::sign(b"legacy sealed envelope", &key, None).unwrap();
    let legacy = MajikSignatureEnvelopeV1::empty()
        .with_file_version(first)
        .unwrap()
        .with_file_version(second)
        .unwrap()
        .with_signature(legacy_signature.to_json())
        .unwrap()
        .with_seal(&signer_id, Some(STAMP))
        .unwrap();

    assert!(legacy.verify_version_chain_integrity().valid);

    let migrated = MajikSignatureEnvelopeV2::from_legacy_json(&legacy.to_json()).unwrap();
    let json = migrated.to_json();
    assert_eq!(json.signatures.len(), 1);
    assert_eq!(json.signatures[0].payload_version, 1);
    assert_eq!(json.seal.as_ref().unwrap().payload_version, 1);

    let versions = json.file_versions.as_ref().unwrap();
    assert_eq!(versions.len(), 2);
    assert_eq!(versions[0].hash_version, 1);
    assert_eq!(versions[1].hash_version, 1);
    assert_eq!(versions[1].previous_version_hash.as_ref().unwrap().alg, "hash:sha-256");

    assert!(migrated.verify_version_chain_integrity().valid);
    assert!(migrated.verify_seal().valid);

    let from_json = MajikSignatureEnvelopeV2::from_json(json.clone()).unwrap();
    assert!(from_json.verify_version_chain_integrity().valid);
    assert!(from_json.verify_seal().valid);

    let from_cbor = MajikSignatureEnvelopeV2::from_cbor(&migrated.to_cbor().unwrap()).unwrap();
    assert_eq!(from_cbor.to_json().seal.as_ref().unwrap().payload_version, 1);
    assert!(from_cbor.verify_version_chain_integrity().valid);
    assert!(from_cbor.verify_seal().valid);

    let mut broken_chain = json;
    broken_chain.file_versions.as_mut().unwrap()[1].previous_version_hash =
        Some(majik_signature::MajikHash::digest(b"wrong previous link", HashAlgorithmId::Sha256).to_json());
    let error = MajikSignatureEnvelopeV2::from_json(broken_chain).unwrap_err();
    assert!(error.to_string().contains("previousVersionHash does not link"));
}

#[test]
fn policy_v0_allowlist_seal_preimage_survives_json_and_cbor_round_trips() {
    let issuer = new_key("policy-v0-envelope-issuer");
    let issuer_id = issuer.fingerprint().to_string();
    let allowlist = vec![expected_signer(&issuer)];
    let allowlist_hash =
        MajikSignatureEnvelopeV2::hash_allowlist(&allowlist, Some(HashAlgorithmId::Sha384)).unwrap();
    let unsigned = MajikSignatureEnvelopeV2::empty().with_allowlist(&allowlist, &issuer_id).unwrap();
    let options = SignOptionsV2 {
        hash_algorithm: Some(HashAlgorithmId::Sha384),
        allowlist_hash: Some(allowlist_hash),
        timestamp: Some(STAMP.into()),
        ..SignOptionsV2::default()
    };
    let issuer_record =
        MajikSignatureRecordV2::sign(b"policy-v0 envelope content", &issuer, Some(&options)).unwrap();
    let signed = unsigned.with_signature(&issuer_record).unwrap();

    assert_eq!(signed.to_json().policy.as_ref().unwrap().version, 0);
    assert!(signed.verify_policy_integrity().valid);

    let sealed = signed.with_seal(&issuer_id, STAMP, Some(HashAlgorithmId::Sha512)).unwrap();
    assert_eq!(sealed.to_json().seal.as_ref().unwrap().payload_version, 2);
    assert_eq!(sealed.to_json().seal.as_ref().unwrap().hash.alg, "hash:sha-512");
    assert!(sealed.verify_policy_integrity().valid);
    assert!(sealed.verify_seal().valid);

    let from_json = MajikSignatureEnvelopeV2::from_json(sealed.to_json()).unwrap();
    assert_eq!(from_json.to_json().policy.unwrap().version, 0);
    assert!(from_json.verify_policy_integrity().valid);
    assert!(from_json.verify_seal().valid);

    let from_cbor = MajikSignatureEnvelopeV2::from_cbor(&sealed.to_cbor().unwrap()).unwrap();
    assert_eq!(from_cbor.to_json().policy.unwrap().version, 0);
    assert!(from_cbor.verify_policy_integrity().valid);
    assert!(from_cbor.verify_seal().valid);
}

#[test]
fn v2_envelope_revision_and_allowlist_commitments_use_selected_hash_algorithms() {
    let issuer = new_key("envelope-selected-commitment-algorithms");
    let issuer_id = issuer.fingerprint().to_string();
    let allowlist = vec![expected_signer(&issuer)];
    let allowlist_hash =
        MajikSignatureEnvelopeV2::hash_allowlist(&allowlist, Some(HashAlgorithmId::Sha384)).unwrap();
    assert_eq!(allowlist_hash.alg(), HashAlgorithmId::Sha384);

    let unsigned = MajikSignatureEnvelopeV2::empty().with_allowlist(&allowlist, &issuer_id).unwrap();
    let options = SignOptionsV2 {
        hash_algorithm: Some(HashAlgorithmId::Sha384),
        allowlist_hash: Some(allowlist_hash),
        timestamp: Some(STAMP.into()),
        ..SignOptionsV2::default()
    };
    let issuer_record =
        MajikSignatureRecordV2::sign(b"selected envelope algorithms", &issuer, Some(&options)).unwrap();
    let signed = unsigned.with_signature(&issuer_record).unwrap();

    let first = signed
        .with_file_version(FileVersionV2Input {
            version: 1,
            timestamp: STAMP.into(),
            content_hash: majik_signature::MajikHash::digest(b"revision one", HashAlgorithmId::Sha384)
                .to_json(),
            previous_version_hash: None,
            created_by: Some(issuer_id.clone()),
            message: Some("first".into()),
        })
        .unwrap();
    let first_entry = first.to_json().file_versions.unwrap()[0].clone();
    let first_link =
        MajikSignatureEnvelopeV2::hash_file_version_entry(&first_entry, Some(HashAlgorithmId::Sha512))
            .unwrap();
    assert_eq!(first_link.alg(), HashAlgorithmId::Sha512);

    let second = first
        .with_file_version(FileVersionV2Input {
            version: 2,
            timestamp: "2026-12-10T09:32:00.000Z".into(),
            content_hash: majik_signature::MajikHash::digest(b"revision two", HashAlgorithmId::Sha3_256)
                .to_json(),
            previous_version_hash: Some(first_link.to_json()),
            created_by: Some(issuer_id.clone()),
            message: Some("second".into()),
        })
        .unwrap();
    assert!(second.verify_version_chain_integrity().valid);
    let chain_hash = MajikSignatureEnvelopeV2::hash_file_version_chain(
        &second.to_json().file_versions.unwrap(),
        Some(HashAlgorithmId::Sha3_512),
    )
    .unwrap();
    assert_eq!(chain_hash.alg(), HashAlgorithmId::Sha3_512);

    let sealed =
        second.with_seal(&issuer_id, "2026-12-10T09:33:00.000Z", Some(HashAlgorithmId::Sha3_256)).unwrap();
    assert_eq!(sealed.to_json().seal.as_ref().unwrap().hash.alg, "hash:sha3-256");
    assert!(sealed.verify_seal().valid);
}

#[test]
fn sealed_v2_envelope_rejects_signature_append_without_mutating_the_seal() {
    let issuer = new_key("sealed-envelope-append-issuer");
    let additional = new_key("sealed-envelope-append-additional");
    let content = b"a sealed envelope must not accept another signature";
    let original = MajikSignatureRecordV2::sign(content, &issuer, None).unwrap();
    let unsigned = MajikSignatureEnvelopeV2::empty().with_signature(&original).unwrap();
    let issuer_id = issuer.fingerprint().to_string();
    let sealed = unsigned.with_seal(&issuer_id, STAMP, Some(HashAlgorithmId::Sha3_512)).unwrap();
    assert!(sealed.is_sealed());
    assert!(sealed.verify_seal().valid);

    let attempted = MajikSignatureRecordV2::sign(content, &additional, None).unwrap();
    let error = sealed.with_signature(&attempted).unwrap_err();
    assert!(error.to_string().contains("Cannot append a signature to a sealed V2 envelope"));

    // A rejected append is immutable: the original signed record and seal remain intact.
    assert_eq!(sealed.signatures().len(), 1);
    assert_eq!(sealed.to_json().seal.as_ref().unwrap().sealed_by, issuer_id);
    assert!(sealed.verify_seal().valid);
}

#[test]
fn replacing_a_signer_record_is_immutable_and_recomputes_algorithm_union() {
    let key = new_key("envelope-signer-replacement");
    let content = b"replace the same signer's V2 record with a new algorithm profile";
    let original = MajikSignatureRecordV2::sign(
        content,
        &key,
        Some(&SignOptionsV2 {
            algorithms: Some(vec!["classic:ed25519".into()]),
            timestamp: Some("2026-12-10T08:00:00.000Z".into()),
            ..SignOptionsV2::default()
        }),
    )
    .unwrap();
    let envelope = MajikSignatureEnvelopeV2::empty().with_signature(&original).unwrap();
    assert_eq!(envelope.to_json().signatures.len(), 1);
    assert_eq!(envelope.to_json().alg, vec!["classic:ed25519"]);

    let replacement = MajikSignatureRecordV2::sign(
        content,
        &key,
        Some(&SignOptionsV2 {
            algorithms: Some(vec!["pq:ml-dsa-87".into()]),
            timestamp: Some("2026-12-10T08:01:00.000Z".into()),
            ..SignOptionsV2::default()
        }),
    )
    .unwrap();
    let replaced = envelope.with_signature(&replacement).unwrap();

    // The input envelope remains unchanged; the output has one current record.
    assert_eq!(envelope.to_json().signatures.len(), 1);
    assert_eq!(envelope.to_json().alg, vec!["classic:ed25519"]);
    assert_eq!(replaced.to_json().signatures.len(), 1);
    assert_eq!(replaced.to_json().signatures[0].signer_id, replacement.signer_id());
    assert_eq!(replaced.to_json().alg, vec!["pq:ml-dsa-87"]);

    let trusted = ExpectedSignerV2::from_majik_key(&key, &["pq:ml-dsa-87".to_string()]).unwrap();
    assert!(replaced.signatures()[0].verify(content, &trusted, None).unwrap().valid);
}

#[test]
fn envelope_algorithm_union_is_derived_from_all_contained_signature_records() {
    let hybrid_key = new_key("envelope-alg-union-hybrid");
    let pq_key = new_key("envelope-alg-union-pq");
    let hybrid = MajikSignatureRecordV2::sign(b"union content", &hybrid_key, None).unwrap();
    let pq_only = MajikSignatureRecordV2::sign(
        b"union content",
        &pq_key,
        Some(&SignOptionsV2 { algorithms: Some(vec!["pq:ml-dsa-87".into()]), ..SignOptionsV2::default() }),
    )
    .unwrap();

    let envelope =
        MajikSignatureEnvelopeV2::empty().with_signature(&hybrid).unwrap().with_signature(&pq_only).unwrap();
    assert_eq!(envelope.to_json().alg, vec!["classic:ed25519", "pq:ml-dsa-87"]);
}


#[test]
fn v2_mjksig_sidecar_parser_rejects_malformed_header_lengths_and_payloads() {
    let signer = new_key("malformed-mjksig-sidecar");
    let record = MajikSignatureRecordV2::sign(b"detached sidecar payload", &signer, None).unwrap();
    let envelope = MajikSignatureEnvelopeV2::empty().with_signature(&record).unwrap();
    let encoded = envelope.to_mjksig_bytes().unwrap();
    assert_eq!(MajikSignatureEnvelopeV2::from_mjksig(&encoded).unwrap().to_json(), envelope.to_json());

    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();

    cases.push(("short header", encoded[..MJKSIG_HEADER_LEN - 1].to_vec()));

    let mut bad_magic = encoded.clone();
    bad_magic[0] ^= 0x01;
    cases.push(("bad magic", bad_magic));

    let mut unsupported_version = encoded.clone();
    unsupported_version[MJKSIG_MAGIC_LEN] = 0xff;
    cases.push(("unsupported container version", unsupported_version));

    let mut reserved = encoded.clone();
    reserved[MJKSIG_MAGIC_LEN + 1] = 1;
    cases.push(("nonzero reserved header byte", reserved));

    let mut zero_length = encoded.clone();
    zero_length[MJKSIG_MAGIC_LEN + 2..MJKSIG_HEADER_LEN].copy_from_slice(&0u32.to_be_bytes());
    cases.push(("zero payload length", zero_length));

    let mut declared_too_long = encoded.clone();
    let actual = encoded.len() - MJKSIG_HEADER_LEN;
    declared_too_long[MJKSIG_MAGIC_LEN + 2..MJKSIG_HEADER_LEN]
        .copy_from_slice(&((actual + 1) as u32).to_be_bytes());
    cases.push(("declared payload exceeds input", declared_too_long));

    let mut declared_too_short = encoded.clone();
    declared_too_short[MJKSIG_MAGIC_LEN + 2..MJKSIG_HEADER_LEN]
        .copy_from_slice(&((actual - 1) as u32).to_be_bytes());
    cases.push(("unexpected trailing bytes", declared_too_short));

    let mut trailing = encoded.clone();
    trailing.push(0);
    cases.push(("trailing container byte", trailing));

    let mut invalid_cbor = encoded.clone();
    invalid_cbor[MJKSIG_HEADER_LEN] = 0xff;
    cases.push(("malformed CBOR payload", invalid_cbor));

    let mut truncated_payload = encoded.clone();
    truncated_payload.pop();
    cases.push(("truncated payload", truncated_payload));

    for (label, bytes) in cases {
        assert!(
            MajikSignatureEnvelopeV2::from_mjksig(&bytes).is_err(),
            "malformed MJKSIG sidecar must fail closed: {label}"
        );
    }
}
