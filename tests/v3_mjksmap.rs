use base64::Engine as _;
use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions};
use majik_signature::core::hash::{HashAlgorithmId, MajikHash};
use majik_signature::protocol::v3::mjksmap::{
    build_mjksmap_root_payload_v3, normalize_mjksmap_path_v3, CreateMjksMapV3Options, MjksMapEntryV3,
    MjksMapFileV3, MjksMapV3,
};
use majik_signature::{
    EnvelopeAlgorithmRuleV3, EnvelopePolicyV3, EnvelopeSignerRuleV3, MultiSigEnvelopeV3JSON,
};

const ISSUER_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSPHRASE: &str = "V3MjksMapIssuerPassphrase123!";
const STAMP: &str = "2027-01-02T00:00:00.000Z";
const ALGORITHM: &str = "classic:ed25519";

fn issuer() -> MajikKey {
    MajikKey::create(
        ISSUER_MNEMONIC,
        PASSPHRASE,
        Some("V3 MJKSMAP test issuer"),
        &MajikKeyCreateOptions { keys: vec![KeyId::Ed25519], ..Default::default() },
    )
    .unwrap()
}

fn entry(path: &str, bytes: &[u8]) -> MjksMapEntryV3 {
    let content_hash = MajikHash::digest(bytes, HashAlgorithmId::Sha256).to_json();
    let policy = test_policy();
    let policy_hash =
        majik_signature::protocol::v3::envelope::MajikSignatureEnvelopeV3::empty(policy.clone())
            .unwrap()
            .create_policy_hash(HashAlgorithmId::Sha256)
            .unwrap()
            .to_json();
    MjksMapEntryV3 {
        path: path.into(),
        content_hash: content_hash.clone(),
        size: Some(bytes.len() as u64),
        mime_type: None,
        envelope: MultiSigEnvelopeV3JSON {
            version: 3,
            alg: vec!["classic:ed25519".into()],
            policy,
            signatures: vec![dummy_signature(&content_hash, &policy_hash)],
            seal: None,
        },
    }
}

fn test_policy() -> EnvelopePolicyV3 {
    EnvelopePolicyV3 {
        version: 3,
        issuer_signer_id: "ERERERERERERERERERERERERERERERERERERERERERE=".into(),
        issuer_algorithms: vec!["classic:ed25519".into()],
        signers: EnvelopeSignerRuleV3::Open,
        algorithms: EnvelopeAlgorithmRuleV3::Issuer,
        required_signers: None,
        quorum: None,
    }
}

fn dummy_signature(
    content_hash: &majik_signature::core::hash::MajikHashJSON,
    policy_hash: &majik_signature::core::hash::MajikHashJSON,
) -> majik_signature::MajikSignatureV3JSON {
    // The manifest only commits to the envelope wire model; signature verification
    // remains the responsibility of the envelope verifier.
    let signature = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
    serde_json::from_value(serde_json::json!({
        "version":3,"payloadVersion":3,
        "signerId":"ERERERERERERERERERERERERERERERERERERERERERE=",
        "keys":[{"id":"classic:ed25519","publicKey":"ERERERERERERERERERERERERERERERERERERERERERE="}],
        "contentHash":content_hash,
        "timestamp":"2027-01-02T00:00:00.000Z",
        "signatures":[{"alg":"classic:ed25519","signature":signature}],
        "policyHash":policy_hash
    }))
    .unwrap()
}

#[test]
fn paths_are_canonicalized_and_traversal_segments_are_rejected() {
    assert_eq!(normalize_mjksmap_path_v3("docs/report.pdf").unwrap(), "docs/report.pdf");
    assert_eq!(normalize_mjksmap_path_v3("/etc/passwd").unwrap(), "etc/passwd");
    assert_eq!(normalize_mjksmap_path_v3("a\\b").unwrap(), "a/b");
    assert_eq!(normalize_mjksmap_path_v3("C:/secret").unwrap(), "secret");
    for path in ["", "../secret", "a/../secret", "a//b", "a/./b"] {
        assert!(normalize_mjksmap_path_v3(path).is_err(), "accepted path: {path}");
    }
}

#[test]
fn root_commitment_is_independent_of_input_order_but_binds_all_entry_fields() {
    let first = vec![entry("b.bin", b"B"), entry("a.bin", b"A")];
    let mut second = first.clone();
    second.reverse();
    assert_eq!(
        build_mjksmap_root_payload_v3(STAMP, &first).unwrap(),
        build_mjksmap_root_payload_v3(STAMP, &second).unwrap()
    );
    let mut changed = first.clone();
    changed[0].size = changed[0].size.map(|size| size + 1);
    assert_ne!(
        build_mjksmap_root_payload_v3(STAMP, &first).unwrap(),
        build_mjksmap_root_payload_v3(STAMP, &changed).unwrap()
    );
}

#[test]
fn duplicate_normalized_paths_are_rejected() {
    let duplicate = vec![entry("docs\\report.pdf", b"A"), entry("docs/report.pdf", b"B")];
    assert!(build_mjksmap_root_payload_v3(STAMP, &duplicate).is_err());
}

#[test]
fn manifest_verification_requires_exact_path_coverage_and_original_content_bytes() {
    let entries = vec![entry("a.txt", b"alpha"), entry("b.txt", b"beta")];
    let issuer = issuer();
    let manifest = MjksMapV3::create(
        entries,
        &issuer,
        &CreateMjksMapV3Options {
            created_at: Some(STAMP.into()),
            issuer_algorithms: Some(vec![ALGORITHM.into()]),
            timestamp: Some(STAMP.into()),
            ..Default::default()
        },
    )
    .unwrap();
    let files = vec![
        MjksMapFileV3 { path: "a.txt", content: b"alpha" },
        MjksMapFileV3 { path: "b.txt", content: b"beta" },
    ];
    let valid = manifest.verify_files(&files).unwrap();
    assert!(valid.root_valid && valid.coverage_valid);
    assert!(valid.entries.iter().all(|entry| entry.size_matches && entry.digest_matches));

    let missing = manifest.verify_files(&files[..1]).unwrap();
    assert!(!missing.coverage_valid);
    assert!(!missing.reason.is_none());

    let tampered = [
        MjksMapFileV3 { path: "a.txt", content: b"changed" },
        MjksMapFileV3 { path: "b.txt", content: b"beta" },
    ];
    let invalid = manifest.verify_files(&tampered).unwrap();
    assert!(invalid.coverage_valid);
    assert!(!invalid.entries[0].digest_matches);
}
