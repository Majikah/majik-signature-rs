//! Targeted format-handler capability and malformed-container regression matrix.

use majik_signature::core::embed::handlers::{
    FlacHandler, JpegHandler, MkvHandler, Mp3Handler, Mp4Handler, OfficeHandler, PdfHandler, PngHandler,
    TextHandler, WavHandler,
};
use majik_signature::core::embed::types::FormatHandler;
use majik_signature::core::embed::zipio::{zip_stored, ZipEntries};

const ENVELOPE: &str = r#"{"schemaVersion":2,"kind":"handler-matrix"}"#;
const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

fn assert_declared_mimes_are_claimed(handler: &dyn FormatHandler) {
    for mime in handler.supported_mime_types() {
        assert!(
            handler.can_handle(&[], Some(mime)),
            "{} must claim its declared MIME type {mime}",
            handler.name()
        );
    }
}

fn minimal_png() -> Vec<u8> {
    let mut bytes = PNG_SIGNATURE.to_vec();
    for (kind, data) in [("IHDR", vec![0u8; 13]), ("IDAT", vec![1, 2, 3]), ("IEND", vec![])] {
        bytes.extend_from_slice(&(data.len() as u32).to_be_bytes());
        bytes.extend_from_slice(kind.as_bytes());
        bytes.extend_from_slice(&data);
        bytes.extend_from_slice(&[0, 0, 0, 0]);
    }
    bytes
}

#[test]
fn every_builtin_handler_claims_each_declared_mime_type() {
    let handlers: [&dyn FormatHandler; 10] = [
        &FlacHandler,
        &JpegHandler,
        &MkvHandler,
        &Mp3Handler,
        &Mp4Handler,
        &OfficeHandler,
        &PdfHandler,
        &PngHandler,
        &TextHandler,
        &WavHandler,
    ];
    for handler in handlers {
        assert_declared_mimes_are_claimed(handler);
    }

    assert!(!PdfHandler.can_handle(b"", Some("application/octet-stream")));
    assert!(!PngHandler.can_handle(b"", Some("application/octet-stream")));
    assert!(!OfficeHandler.can_handle(b"", Some("application/octet-stream")));
}

#[test]
fn pdf_signature_trailer_roundtrips_and_rejects_mutated_or_truncated_blocks() {
    let handler = PdfHandler;
    let original = b"%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF\n";
    let signed = handler.embed(original, ENVELOPE).unwrap();

    assert_eq!(handler.extract(&signed).unwrap().as_deref(), Some(ENVELOPE));
    assert_eq!(handler.strip(&signed).unwrap(), original);

    let marker = b"\n%%MajikSig%%\n";
    let marker_offset = signed.windows(marker.len()).position(|window| window == marker).unwrap();

    let mut trailing = signed.clone();
    trailing.push(b'\n');
    assert!(handler.extract(&trailing).unwrap().is_none());
    assert!(handler.diagnose(&trailing).is_some());

    let mut zero_length = signed.clone();
    let end = zero_length.len();
    zero_length[end - 4..].copy_from_slice(&0u32.to_be_bytes());
    assert!(handler.extract(&zero_length).unwrap().is_none());
    assert!(handler.diagnose(&zero_length).is_some());

    let mut oversized_length = signed.clone();
    let end = oversized_length.len();
    oversized_length[end - 4..].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(handler.extract(&oversized_length).unwrap().is_none());
    assert!(handler.diagnose(&oversized_length).is_some());

    let mut malformed_utf8 = original.to_vec();
    malformed_utf8.extend_from_slice(marker);
    malformed_utf8.push(0xff);
    malformed_utf8.extend_from_slice(&1u32.to_be_bytes());
    assert!(handler.extract(&malformed_utf8).unwrap().is_none());
    assert!(handler.diagnose(&malformed_utf8).is_some());

    let mut damaged_marker = signed;
    damaged_marker[marker_offset] ^= 1;
    assert!(handler.extract(&damaged_marker).unwrap().is_none());
    assert_eq!(handler.diagnose(&damaged_marker), None);
}

#[test]
fn png_signature_chunk_replaces_prior_metadata_and_truncated_chunks_are_safe() {
    let handler = PngHandler;
    let original = minimal_png();
    let first = handler.embed(&original, ENVELOPE).unwrap();
    assert_eq!(handler.extract(&first).unwrap().as_deref(), Some(ENVELOPE));
    assert_eq!(handler.strip(&first).unwrap(), original);

    let replacement = r#"{"schemaVersion":2,"kind":"replacement"}"#;
    let replaced = handler.embed(&first, replacement).unwrap();
    assert_eq!(handler.extract(&replaced).unwrap().as_deref(), Some(replacement));
    assert_eq!(handler.strip(&replaced).unwrap(), original);
    assert_eq!(
        replaced.windows(b"majik-signature".len()).filter(|window| *window == b"majik-signature").count(),
        1,
        "re-embedding must not leave duplicate Majik iTXt metadata"
    );

    // A declared chunk length larger than the available input must not panic
    // or manufacture a signature block. PNG CRC validation is intentionally
    // not asserted here; this handler's parser is a bounded structural reader.
    let mut truncated = PNG_SIGNATURE.to_vec();
    truncated.extend_from_slice(&u32::MAX.to_be_bytes());
    truncated.extend_from_slice(b"IDAT");
    assert!(handler.extract(&truncated).unwrap().is_none());
    assert_eq!(handler.strip(&truncated).unwrap(), truncated);
}

fn odf_archive(mime: &str) -> Vec<u8> {
    let mut entries = ZipEntries::new();
    entries.set("mimetype".into(), mime.as_bytes().to_vec());
    entries.set("content.xml".into(), b"<office:document-content/>".to_vec());
    zip_stored(&entries).unwrap()
}

#[test]
fn odf_mimetype_sniffing_and_signature_roundtrip_cover_all_three_families() {
    let handler = OfficeHandler;
    for mime in [
        "application/vnd.oasis.opendocument.text",
        "application/vnd.oasis.opendocument.spreadsheet",
        "application/vnd.oasis.opendocument.presentation",
    ] {
        let original = odf_archive(mime);
        assert!(handler.can_handle(&original, None), "ODF sniff failed for {mime}");

        let signed = handler.embed(&original, ENVELOPE).unwrap();
        assert_eq!(handler.extract(&signed).unwrap().as_deref(), Some(ENVELOPE), "{mime}");
        assert_eq!(handler.strip(&signed).unwrap(), original, "{mime}");
    }
}

#[test]
fn ooxml_sniffing_covers_word_excel_and_powerpoint_package_entries() {
    let handler = OfficeHandler;
    for entry in ["word/document.xml", "xl/workbook.xml", "ppt/presentation.xml"] {
        let mut entries = ZipEntries::new();
        entries.set(entry.into(), b"<package/>".to_vec());
        let archive = zip_stored(&entries).unwrap();
        assert!(handler.can_handle(&archive, None), "OOXML sniff failed for {entry}");

        let signed = handler.embed(&archive, ENVELOPE).unwrap();
        assert_eq!(handler.extract(&signed).unwrap().as_deref(), Some(ENVELOPE), "{entry}");
        assert_eq!(handler.strip(&signed).unwrap(), archive, "{entry}");
    }
}
