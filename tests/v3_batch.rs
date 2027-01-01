use std::io::Cursor;

use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions};
use majik_signature::core::hash::HashAlgorithmId;
use majik_signature::protocol::v3::batch::{
    create_mjksmap_batch_v3, read_mjksmap_streaming_inputs_v3, verify_mjksmap_batch_v3, MjksMapBatchInputV3,
    MjksMapBatchLimitsV3, MjksMapStreamingInputV3,
};
use majik_signature::{
    CreateEnvelopeV3Options, CreateMjksMapV3Options, MajikSignatureV3, MultiSigEnvelopeV3JSON,
    VerifyEnvelopeOptionsV3,
};

const ISSUER_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSPHRASE: &str = "V3BatchIssuerPassphrase123!";
const STAMP: &str = "2027-01-02T00:00:00.000Z";
const ALGORITHM: &str = "classic:ed25519";

fn issuer() -> MajikKey {
    MajikKey::create(
        ISSUER_MNEMONIC,
        PASSPHRASE,
        Some("V3 MJKSMAP batch issuer"),
        &MajikKeyCreateOptions { keys: vec![KeyId::Ed25519], ..Default::default() },
    )
    .unwrap()
}

fn signed_envelope(content: &[u8], issuer: &MajikKey) -> MultiSigEnvelopeV3JSON {
    MajikSignatureV3::create_envelope(
        content,
        issuer,
        &CreateEnvelopeV3Options {
            issuer_algorithms: Some(vec![ALGORITHM.into()]),
            hash_algorithm: Some(HashAlgorithmId::Sha256),
            timestamp: Some(STAMP.into()),
            ..Default::default()
        },
    )
    .unwrap()
    .to_json()
}

fn inputs(issuer: &MajikKey) -> Vec<MjksMapBatchInputV3> {
    [("a.bin", b"alpha".as_slice()), ("b.bin", b"beta".as_slice())]
        .into_iter()
        .map(|(path, content)| MjksMapBatchInputV3 {
            path: path.into(),
            content: content.to_vec(),
            envelope: signed_envelope(content, issuer),
        })
        .collect()
}

#[test]
fn buffered_batch_manifest_binds_original_bytes_and_signed_envelopes() {
    let issuer = issuer();
    let inputs = inputs(&issuer);
    let limits = MjksMapBatchLimitsV3::default();
    let manifest = create_mjksmap_batch_v3(
        &inputs,
        &issuer,
        &CreateMjksMapV3Options {
            created_at: Some(STAMP.into()),
            issuer_algorithms: Some(vec![ALGORITHM.into()]),
            timestamp: Some(STAMP.into()),
            ..Default::default()
        },
        limits,
    )
    .unwrap();

    assert_eq!(manifest.entries().len(), 2);
    assert_eq!(manifest.entries()[0].path, "a.bin");

    let expected = MajikSignatureV3::expected_signer_from_key(&issuer, &[ALGORITHM.into()]).unwrap();
    let verification = verify_mjksmap_batch_v3(
        &manifest,
        &inputs,
        &VerifyEnvelopeOptionsV3 {
            expected_signers: vec![expected],
            require_trusted_signers: Some(true),
            ..Default::default()
        },
        limits,
    )
    .unwrap();

    assert!(verification.valid);
    assert_eq!(verification.verified_files, 2);
    assert_eq!(verification.failed_files, 0);
}

#[test]
fn streaming_batch_preserves_exact_bytes_and_rejects_oversized_files() {
    let mut first = Cursor::new(b"alpha".to_vec());
    let mut second = Cursor::new(b"beta".to_vec());
    let mut inputs = [
        MjksMapStreamingInputV3 { path: "a.bin", reader: &mut first },
        MjksMapStreamingInputV3 { path: "b.bin", reader: &mut second },
    ];
    let result = read_mjksmap_streaming_inputs_v3(&mut inputs, MjksMapBatchLimitsV3::default()).unwrap();
    assert_eq!(result[0].1, b"alpha");
    assert_eq!(result[1].1, b"beta");

    let mut huge = Cursor::new(vec![0u8; 16]);
    let mut oversized = [MjksMapStreamingInputV3 { path: "large.bin", reader: &mut huge }];
    let limits = MjksMapBatchLimitsV3 { max_file_bytes: 8, max_total_bytes: 32, max_files: 2 };
    assert!(read_mjksmap_streaming_inputs_v3(&mut oversized, limits).is_err());
}

#[test]
fn streaming_batch_rejects_duplicate_paths() {
    let mut a = Cursor::new(b"A".to_vec());
    let mut b = Cursor::new(b"B".to_vec());
    let mut inputs = [
        MjksMapStreamingInputV3 { path: "docs/report.pdf", reader: &mut a },
        MjksMapStreamingInputV3 { path: "docs/report.pdf", reader: &mut b },
    ];
    assert!(read_mjksmap_streaming_inputs_v3(&mut inputs, MjksMapBatchLimitsV3::default()).is_err());
}
