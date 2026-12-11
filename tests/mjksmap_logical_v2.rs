//! Logical V2 MJKSMAP parity: immutable path operations, lookup, root integrity,
//! JSON normalization, and the framed CBOR container.

mod common;

use ciborium::value::Value as CborValue;
use common::new_key;
use majik_signature::core::cbor::{decode_cbor, encode_cbor};
use majik_signature::core::constants::{MJKSMAP_CBOR_VERSION, MJKSMAP_MAGIC};
use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
use majik_signature::{
    create_majik_signature_map_entry_v2, HashAlgorithmId, MajikHash, MajikSignatureMapV2, MjksMapEntryV2,
    MjksMapV2Input, SignOptionsV2, MJKSMAP_HEADER_LEN, MJKSMAP_MAGIC_LEN,
};

const CREATED_AT: &str = "2026-12-10T08:00:00.000Z";

fn signed_entry(
    path: &str,
    content: &[u8],
    key_label: &str,
    hash_algorithm: HashAlgorithmId,
) -> MjksMapEntryV2 {
    let key = new_key(key_label);
    let options = SignOptionsV2 {
        hash_algorithm: Some(hash_algorithm),
        timestamp: Some(CREATED_AT.into()),
        ..SignOptionsV2::default()
    };
    let signature = MajikSignatureRecordV2::sign(content, &key, Some(&options)).unwrap();
    let envelope = MajikSignatureEnvelopeV2::empty().with_signature(&signature).unwrap();

    create_majik_signature_map_entry_v2(path, content, &envelope, Some("text/plain")).unwrap()
}

fn empty_map() -> MajikSignatureMapV2 {
    MajikSignatureMapV2::empty(Some(CREATED_AT.into())).unwrap()
}

#[test]
fn v2_map_exposes_typescript_equivalent_metadata_and_hash_value_accessors() {
    let map = empty_map();
    assert_eq!(map.version(), 2);
    assert_eq!(map.created_at(), CREATED_AT);
    assert!(map.entries().is_empty());
    assert_eq!(map.size(), 0);
    assert_eq!(map.hash().alg, HashAlgorithmId::Sha3_512.as_str());
    assert!(map.hash_value().unwrap().equals(&MajikHash::from_json(map.hash()).unwrap()));
    assert!(map.verify_hash().unwrap());
}

#[test]
fn v2_map_path_operations_are_immutable_and_replace_by_normalized_path() {
    let original_content = b"original map entry";
    let replacement_content = b"replacement map entry";
    let original_entry = signed_entry(
        r"C:\docs\report.txt",
        original_content,
        "mjksmap-logical-original",
        HashAlgorithmId::Sha256,
    );
    let original_map = empty_map().with_entry(original_entry).unwrap();

    assert_eq!(original_map.size(), 1);
    assert_eq!(original_map.entries()[0].path, "docs/report.txt");
    assert_eq!(
        original_map.get_by_path(r"C:\docs\report.txt").unwrap().unwrap().size,
        Some(original_content.len() as u64)
    );

    let replacement_entry = signed_entry(
        "docs/report.txt",
        replacement_content,
        "mjksmap-logical-replacement",
        HashAlgorithmId::Sha3_512,
    );
    let replaced_map = original_map.with_entry(replacement_entry).unwrap();

    // The receiver is unchanged; only the returned manifest contains the
    // replacement. The same normalized path never produces two entries.
    assert_eq!(original_map.size(), 1);
    assert_eq!(replaced_map.size(), 1);
    assert_eq!(original_map.resolve("docs/report.txt", original_content).unwrap().hash_matches, Some(true));
    assert_eq!(
        replaced_map.resolve("docs/report.txt", replacement_content).unwrap().hash_matches,
        Some(true)
    );
    assert_eq!(replaced_map.resolve("docs/report.txt", original_content).unwrap().hash_matches, Some(false));

    let removed = replaced_map.without_path(r"C:\docs\report.txt").unwrap();
    assert_eq!(removed.size(), 0);
    assert_eq!(replaced_map.size(), 1);
    assert!(removed.verify_hash().unwrap());
    assert!(replaced_map.get_by_path("docs/../report.txt").is_err());
}

#[test]
fn v2_map_rejects_duplicate_json_paths_after_normalization() {
    let entry = signed_entry(
        "docs/report.txt",
        b"duplicate normalized path",
        "mjksmap-logical-duplicate",
        HashAlgorithmId::Sha3_512,
    );
    let mut windows_spelling = entry.clone();
    windows_spelling.path = r"C:\docs\report.txt".into();

    let result = MajikSignatureMapV2::from_json(MjksMapV2Input {
        version: 2,
        created_at: CREATED_AT.into(),
        entries: vec![entry.clone(), windows_spelling],
        hash: None,
    });
    let error = result.unwrap_err();
    assert!(error.to_string().to_lowercase().contains("duplicate"));
}

#[test]
fn v2_map_hash_lookup_and_resolution_keep_the_digest_algorithm_identity() {
    let content = b"same content, different digest algorithms";
    let sha256_entry =
        signed_entry("docs/sha256.txt", content, "mjksmap-logical-sha256", HashAlgorithmId::Sha256);
    let sha3_entry =
        signed_entry("docs/sha3.txt", content, "mjksmap-logical-sha3", HashAlgorithmId::Sha3_512);
    let map = empty_map().with_entry(sha256_entry.clone()).unwrap().with_entry(sha3_entry.clone()).unwrap();

    let sha256_matches = map.find_by_hash(&sha256_entry.content_hash).unwrap();
    let sha3_matches = map.find_by_hash(&sha3_entry.content_hash).unwrap();
    assert_eq!(sha256_matches.len(), 1);
    assert_eq!(sha256_matches[0].path, "docs/sha256.txt");
    assert_eq!(sha3_matches.len(), 1);
    assert_eq!(sha3_matches[0].path, "docs/sha3.txt");

    let resolved = map.resolve(r"docs\sha256.txt", content).unwrap();
    assert!(resolved.found);
    assert_eq!(resolved.hash_matches, Some(true));
    assert_eq!(resolved.entry.unwrap().content_hash.alg, HashAlgorithmId::Sha256.as_str());

    let tampered = map.resolve("docs/sha3.txt", b"tampered file bytes").unwrap();
    assert!(tampered.found);
    assert_eq!(tampered.hash_matches, Some(false));

    let missing = map.resolve("docs/missing.txt", content).unwrap();
    assert!(!missing.found);
    assert!(missing.entry.is_none());
    assert_eq!(missing.hash_matches, None);
}

#[test]
fn v2_map_hash_lookup_returns_all_duplicate_content_candidates() {
    let content = b"duplicate content can exist at multiple V2 manifest paths";
    let original = signed_entry(
        "docs/original.txt",
        content,
        "mjksmap-v2-relocation-original",
        HashAlgorithmId::Sha3_512,
    );
    let duplicate =
        signed_entry("archive/copy.txt", content, "mjksmap-v2-relocation-copy", HashAlgorithmId::Sha3_512);
    let digest = original.content_hash.clone();
    let map = empty_map().with_entry(original).unwrap().with_entry(duplicate).unwrap();

    let candidates = map.find_by_hash(&digest).unwrap();
    assert_eq!(candidates.len(), 2);
    assert_eq!(
        candidates.iter().map(|entry| entry.path.as_str()).collect::<Vec<_>>(),
        vec!["docs/original.txt", "archive/copy.txt"]
    );

    // TypeScript 2.0.2 V2 resolve remains path-exact. A caller resolving a
    // moved file uses find_by_hash to obtain every possible original-path
    // candidate; duplicates are not silently collapsed to one entry.
    let missing_path = map.resolve("recovered/renamed.txt", content).unwrap();
    assert!(!missing_path.found);
    assert!(missing_path.entry.is_none());
    assert_eq!(missing_path.hash_matches, None);
}

#[test]
fn v2_map_json_normalizes_legacy_hashless_input_and_rejects_stale_root_hashes() {
    let entry = signed_entry(
        "docs/integrity.txt",
        b"root commitment integrity",
        "mjksmap-logical-integrity",
        HashAlgorithmId::Sha3_512,
    );
    let map = empty_map().with_entry(entry).unwrap();
    let json = map.to_json();

    assert!(map.verify_hash().unwrap());
    assert_eq!(json.hash.alg, HashAlgorithmId::Sha3_512.as_str());
    assert_eq!(json.hash.hash.len(), 128);

    let round_trip = MajikSignatureMapV2::from_json(MjksMapV2Input {
        version: json.version,
        created_at: json.created_at.clone(),
        entries: json.entries.clone(),
        hash: Some(json.hash.clone()),
    })
    .unwrap();
    assert_eq!(round_trip.hash(), map.hash());

    // V2 manifests predating the root-hash field are accepted and normalized
    // to the current hash-bearing JSON representation.
    let hashless = MajikSignatureMapV2::from_json(MjksMapV2Input {
        version: json.version,
        created_at: json.created_at.clone(),
        entries: json.entries.clone(),
        hash: None,
    })
    .unwrap();
    assert_eq!(hashless.hash(), map.hash());
    assert!(hashless.to_json().hash.hash.len() == 128);

    let encoded = serde_json::to_string(&hashless.to_json()).unwrap();
    let parsed = MajikSignatureMapV2::from_json_str(&encoded).unwrap();
    assert_eq!(parsed.hash(), map.hash());
    assert!(parsed.verify_hash().unwrap());

    let mut tampered_entry = json.entries.clone();
    tampered_entry[0].path = "docs/rewritten.txt".into();
    let stale_commitment = MajikSignatureMapV2::from_json(MjksMapV2Input {
        version: json.version,
        created_at: json.created_at.clone(),
        entries: tampered_entry,
        hash: Some(json.hash.clone()),
    });
    assert!(stale_commitment.unwrap_err().to_string().to_lowercase().contains("root hash"));

    let mut tampered_root = json.hash;
    tampered_root.hash = "00".repeat(64);
    let bad_root = MajikSignatureMapV2::from_json(MjksMapV2Input {
        version: json.version,
        created_at: json.created_at,
        entries: json.entries,
        hash: Some(tampered_root),
    });
    assert!(bad_root.is_err());
}

#[test]
fn v2_map_cbor_container_round_trips_and_rejects_framing_tampering() {
    let content = b"framed MJKSMAP v2 payload";
    let entry =
        signed_entry("docs/container.txt", content, "mjksmap-logical-container", HashAlgorithmId::Sha3_512);
    let map = empty_map().with_entry(entry).unwrap();

    let encoded = map.to_mjksmap_bytes().unwrap();
    assert_eq!(encoded[MJKSMAP_MAGIC_LEN], 2);
    assert!(encoded.len() > MJKSMAP_HEADER_LEN);

    let decoded = MajikSignatureMapV2::from_mjksmap(&encoded).unwrap();
    assert_eq!(decoded.size(), 1);
    assert_eq!(decoded.hash(), map.hash());
    assert!(decoded.verify_hash().unwrap());
    assert_eq!(decoded.resolve("docs/container.txt", content).unwrap().hash_matches, Some(true));

    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(MajikSignatureMapV2::from_mjksmap(&trailing).is_err());

    let mut reserved_header_byte = encoded;
    reserved_header_byte[MJKSMAP_MAGIC_LEN + 1] = 1;
    assert!(MajikSignatureMapV2::from_mjksmap(&reserved_header_byte).is_err());
}

#[test]
fn v2_mjksmap_cbor_rejects_unknown_logical_schema_without_fallback() {
    let map = empty_map();
    let encoded = map.to_mjksmap_bytes().unwrap();
    let mut payload = decode_cbor(&encoded[MJKSMAP_HEADER_LEN..]).unwrap();

    let CborValue::Map(fields) = &mut payload else {
        panic!("MJKSMAP payload must be a CBOR map");
    };
    let version = fields
        .iter_mut()
        .find(|(key, _)| matches!(key, CborValue::Text(name) if name == "version"))
        .map(|(_, value)| value)
        .expect("logical schema version");
    *version = CborValue::Integer(99.into());

    let payload = encode_cbor(&payload).unwrap();
    let mut malformed = MJKSMAP_MAGIC.to_vec();
    malformed.push(MJKSMAP_CBOR_VERSION);
    malformed.push(0);
    malformed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    malformed.extend_from_slice(&payload);

    assert!(
        MajikSignatureMapV2::from_mjksmap(&malformed).is_err(),
        "an unknown logical schema must not fall back to legacy V1 parsing"
    );
    assert!(
        majik_signature::utils::migrate_to_latest_bytes(&malformed).is_err(),
        "latest migration must not normalize an unknown logical schema"
    );
    let inspected = majik_signature::utils::inspect_majik_artifact(&malformed, true);
    assert_eq!(inspected.validation, majik_signature::utils::MajikArtifactValidation::Invalid);
    assert!(!inspected.supported);
}
