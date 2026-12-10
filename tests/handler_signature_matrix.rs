//! End-to-end V2 signing and trusted verification across built-in file handlers.

mod common;

use common::new_key;
use majik_signature::core::embed::zipio::{zip_stored, ZipEntries};
use majik_signature::protocol::v2::{
    MajikSignatureEmbedV2, SignFileV2Options, VerificationKeySourceV2, VerifyFileV2Options,
};
use majik_signature::DEFAULT_SIGNATURE_ALGORITHMS;

fn odf_package(mime: &str) -> Vec<u8> {
    let mut entries = ZipEntries::new();
    entries.set("mimetype".into(), mime.as_bytes().to_vec());
    entries.set("content.xml".into(), b"<office:document-content/>".to_vec());
    zip_stored(&entries).unwrap()
}

fn ooxml_package(document_path: &str) -> Vec<u8> {
    let mut entries = ZipEntries::new();
    entries.set("[Content_Types].xml".into(), b"<Types/>".to_vec());
    entries.set(document_path.into(), b"<document/>".to_vec());
    zip_stored(&entries).unwrap()
}

fn png_fixture() -> Vec<u8> {
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    for (kind, data) in [("IHDR", vec![0u8; 13]), ("IDAT", vec![1, 2, 3]), ("IEND", vec![])] {
        bytes.extend_from_slice(&(data.len() as u32).to_be_bytes());
        bytes.extend_from_slice(kind.as_bytes());
        bytes.extend_from_slice(&data);
        bytes.extend_from_slice(&[0, 0, 0, 0]);
    }
    bytes
}

fn wav_fixture() -> Vec<u8> {
    let mut bytes = b"RIFF".to_vec();
    bytes.extend_from_slice(&(4u32 + 8 + 4).to_le_bytes());
    bytes.extend_from_slice(b"WAVEdata");
    bytes.extend_from_slice(&4u32.to_le_bytes());
    bytes.extend_from_slice(&[1, 2, 3, 4]);
    bytes
}

fn mp3_fixture() -> Vec<u8> {
    let mut bytes = b"ID3".to_vec();
    bytes.extend_from_slice(&[3, 0, 0, 0, 0, 0, 13]);
    bytes.extend_from_slice(b"TIT2");
    bytes.extend_from_slice(&3u32.to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 0, b'h', b'i']);
    bytes.extend_from_slice(&[0xff, 0xfb, 0x90, 0x00, 1, 2, 3]);
    bytes
}

fn mp4_box(kind: &str, payload: &[u8]) -> Vec<u8> {
    let mut bytes = u32::try_from(payload.len() + 8).unwrap().to_be_bytes().to_vec();
    bytes.extend_from_slice(kind.as_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

fn mp4_fixture() -> Vec<u8> {
    let mut bytes = mp4_box("ftyp", b"isom\0\0\0\0");
    bytes.extend_from_slice(&mp4_box("moov", &mp4_box("free", &[])));
    bytes.extend_from_slice(&mp4_box("mdat", b"V2 MP4 media payload"));
    bytes
}

fn flac_fixture() -> Vec<u8> {
    let mut bytes = b"fLaC".to_vec();
    bytes.extend_from_slice(&[0x80, 0, 0, 34]);
    bytes.extend_from_slice(&[0u8; 34]);
    bytes.extend_from_slice(&[0xff, 0xf8, 1, 2, 3]);
    bytes
}

fn cases() -> Vec<(&'static str, Vec<u8>, Option<&'static str>)> {
    vec![
        ("text", b"V2 handler integration\n".to_vec(), Some("text/plain")),
        ("pdf", b"%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF\n".to_vec(), None),
        ("png", png_fixture(), None),
        ("jpeg", vec![0xff, 0xd8, 0xff, 0xe0, 0x00, 0x04, 0x00, 0x00, 0xff, 0xd9], None),
        ("wav", wav_fixture(), None),
        ("mp3", mp3_fixture(), None),
        ("mp4", mp4_fixture(), None),
        ("flac", flac_fixture(), None),
        ("matroska", vec![0x1a, 0x45, 0xdf, 0xa3, 0x42, 0x86, 0x81, 0x01], None),
        ("docx", ooxml_package("word/document.xml"), None),
        ("xlsx", ooxml_package("xl/workbook.xml"), None),
        ("pptx", ooxml_package("ppt/presentation.xml"), None),
        ("odt", odf_package("application/vnd.oasis.opendocument.text"), None),
        ("ods", odf_package("application/vnd.oasis.opendocument.spreadsheet"), None),
        ("odp", odf_package("application/vnd.oasis.opendocument.presentation"), None),
    ]
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .unwrap_or_else(|| panic!("fixture does not contain {needle:?}"))
}

fn content_offset(name: &str, signed: &[u8]) -> usize {
    match name {
        "text" => 0,
        "pdf" => 12,
        "png" => 42,
        "jpeg" => 6,
        "wav" => 20,
        "mp3" => 20,
        "mp4" => 40,
        "flac" => 10,
        "matroska" => 7,
        "docx" | "xlsx" | "pptx" => find_bytes(signed, b"<document/>"),
        "odt" | "ods" | "odp" => find_bytes(signed, b"<office:document-content/>"),
        _ => unreachable!("unlisted handler"),
    }
}

#[test]
fn v2_file_signing_and_trusted_verification_cover_every_builtin_handler() {
    let key = new_key("v2-handler-matrix");
    let algorithms = DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|id| (*id).to_string()).collect::<Vec<_>>();
    let trusted = MajikSignatureEmbedV2::expected_signer_from_key(&key, &algorithms).unwrap();

    for (name, original, mime) in cases() {
        let sign_options = SignFileV2Options {
            algorithms: Some(algorithms.clone()),
            content_type: mime.map(str::to_string),
            timestamp: Some("2026-12-10T10:00:00.000Z".into()),
            mime_type: mime.map(str::to_string),
            force_fallback: false,
            ..SignFileV2Options::default()
        };

        let signed = MajikSignatureEmbedV2::sign_file(&original, &key, Some(&sign_options))
            .unwrap_or_else(|error| panic!("{name}: V2 signing failed: {error}"));
        assert_ne!(signed.blob, original, "{name}: signing did not embed an envelope");

        let verify_options = VerifyFileV2Options {
            expected_signers: Some(vec![trusted.clone()]),
            allow_embedded_signers: false,
            mime_type: mime.map(str::to_string),
            force_fallback: false,
            now: None,
        };
        let verified = MajikSignatureEmbedV2::verify_file(&signed.blob, Some(&verify_options))
            .unwrap_or_else(|error| panic!("{name}: V2 verification failed: {error}"));
        assert!(verified.valid, "{name}: trusted verification failed: {:?}", verified.reason);
        assert_eq!(verified.results.len(), 1, "{name}: expected one signature result");
        assert!(verified.results[0].verification.valid, "{name}: signature result is invalid");
        assert_eq!(
            verified.results[0].key_source,
            VerificationKeySourceV2::Caller,
            "{name}: verification must use the caller-supplied trusted key"
        );

        let mut tampered = signed.blob.clone();
        let offset = content_offset(name, &tampered);
        tampered[offset] ^= 0x01;
        let rejected = MajikSignatureEmbedV2::verify_file(&tampered, Some(&verify_options));
        assert!(
            rejected.is_err() || rejected.is_ok_and(|result| !result.valid),
            "{name}: tampered file must not verify"
        );
    }
}
