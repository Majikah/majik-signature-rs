//! Targeted format-handler capability and malformed-container regression matrix.

use majik_signature::core::embed::canonical::{assert_canonical, CanonicalResult};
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

    // Every advertised MIME must be rejected by unrelated handlers when no
    // content bytes exist; a declared type is not a wildcard capability.
    let all_mimes: Vec<&str> =
        handlers.iter().flat_map(|handler| handler.supported_mime_types().iter().copied()).collect();
    for handler in handlers {
        for mime in &all_mimes {
            let declared = handler.supported_mime_types().contains(mime);
            assert_eq!(
                handler.can_handle(&[], Some(mime)),
                declared,
                "{} MIME claim mismatch for {mime}",
                handler.name()
            );
        }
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

fn minimal_jpeg() -> Vec<u8> {
    vec![0xff, 0xd8, 0xff, 0xe0, 0x00, 0x04, 0x00, 0x00, 0xff, 0xd9]
}

fn jpeg_app15(payload: &str) -> Vec<u8> {
    let mut data = b"MAJIK\0".to_vec();
    data.extend_from_slice(payload.as_bytes());
    let length = u16::try_from(data.len() + 2).unwrap();
    let mut segment = vec![0xff, 0xef];
    segment.extend_from_slice(&length.to_be_bytes());
    segment.extend_from_slice(&data);
    segment
}

#[test]
fn jpeg_app15_replacement_removes_duplicate_metadata_and_bounds_truncated_segments() {
    let handler = JpegHandler;
    let original = minimal_jpeg();
    let signed = handler.embed(&original, ENVELOPE).unwrap();
    assert_eq!(handler.extract(&signed).unwrap().as_deref(), Some(ENVELOPE));

    let mut duplicated = signed.clone();
    let eoi = duplicated.len() - 2;
    duplicated.splice(eoi..eoi, jpeg_app15(r#"{"schemaVersion":2,"kind":"duplicate"}"#));
    assert_eq!(handler.extract(&duplicated).unwrap().as_deref(), Some(ENVELOPE));

    let replacement = r#"{"schemaVersion":2,"kind":"jpeg-replacement"}"#;
    let replaced = handler.embed(&duplicated, replacement).unwrap();
    assert_eq!(handler.extract(&replaced).unwrap().as_deref(), Some(replacement));
    assert_eq!(
        replaced.windows(b"MAJIK\0".len()).filter(|window| *window == b"MAJIK\0").count(),
        1,
        "re-embedding must remove every prior Majik APP15 segment"
    );
    assert_eq!(handler.strip(&replaced).unwrap(), original);

    let truncated = [0xff, 0xd8, 0xff, 0xef, 0xff, 0xff];
    assert!(handler.extract(&truncated).unwrap().is_none());
    let _ = handler.strip(&truncated).unwrap();
}

fn minimal_wav() -> Vec<u8> {
    let mut bytes = b"RIFF".to_vec();
    bytes.extend_from_slice(&(4u32 + 8 + 4).to_le_bytes());
    bytes.extend_from_slice(b"WAVEdata");
    bytes.extend_from_slice(&4u32.to_le_bytes());
    bytes.extend_from_slice(&[1, 2, 3, 4]);
    bytes
}

#[test]
fn wav_info_signature_chunk_roundtrips_and_replaces_existing_metadata() {
    let handler = WavHandler;
    let original = minimal_wav();
    let signed = handler.embed(&original, ENVELOPE).unwrap();
    assert_eq!(handler.extract(&signed).unwrap().as_deref(), Some(ENVELOPE));
    assert_eq!(handler.strip(&signed).unwrap(), original);

    let replacement = r#"{"schemaVersion":2,"kind":"wav-replacement"}"#;
    let replaced = handler.embed(&signed, replacement).unwrap();
    assert_eq!(handler.extract(&replaced).unwrap().as_deref(), Some(replacement));
    assert_eq!(
        replaced.windows(b"ISIG".len()).filter(|window| *window == b"ISIG").count(),
        1,
        "re-embedding must remove a prior LIST/INFO/ISIG chunk"
    );
    assert_eq!(handler.strip(&replaced).unwrap(), original);

    let mut malformed = original.clone();
    malformed[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    let _ = handler.extract(&malformed).unwrap();
    let _ = handler.strip(&malformed).unwrap();
}

fn minimal_mp3() -> Vec<u8> {
    let mut bytes = b"ID3".to_vec();
    bytes.extend_from_slice(&[3, 0, 0, 0, 0, 0, 13]);
    bytes.extend_from_slice(b"TIT2");
    bytes.extend_from_slice(&3u32.to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 0, b'h', b'i']);
    bytes.extend_from_slice(&[0xff, 0xfb, 0x90, 0x00, 1, 2, 3]);
    bytes
}

#[test]
fn mp3_declared_tag_and_frame_boundaries_fail_closed_without_data_loss() {
    let handler = Mp3Handler;
    let original = minimal_mp3();
    let signed = handler.embed(&original, ENVELOPE).unwrap();

    let mut oversized_tag = signed.clone();
    oversized_tag[6..10].copy_from_slice(&[0x7f, 0x7f, 0x7f, 0x7f]);
    assert!(handler.extract(&oversized_tag).unwrap().is_none());
    assert_eq!(handler.strip(&oversized_tag).unwrap(), oversized_tag);
    assert!(handler.embed(&oversized_tag, ENVELOPE).is_err());

    let mut oversized_frame = signed.clone();
    let frame = oversized_frame.windows(4).position(|window| window == b"TXXX").unwrap();
    let declared = u32::from_be_bytes(oversized_frame[frame + 4..frame + 8].try_into().unwrap());
    oversized_frame[frame + 4..frame + 8].copy_from_slice(&(declared + 1).to_be_bytes());
    assert!(handler.extract(&oversized_frame).unwrap().is_none());
    assert_eq!(handler.strip(&oversized_frame).unwrap(), oversized_frame);
    assert!(handler.embed(&oversized_frame, ENVELOPE).is_err());

    let no_audio = handler.embed(b"", ENVELOPE).unwrap();
    let truncated = &no_audio[..no_audio.len() - 1];
    assert!(handler.extract(truncated).unwrap().is_none());
    assert_eq!(handler.strip(truncated).unwrap(), truncated);
}

#[test]
fn mp3_txxx_replacement_preserves_existing_id3_frames_and_audio() {
    let handler = Mp3Handler;
    let original = minimal_mp3();
    let signed = handler.embed(&original, ENVELOPE).unwrap();
    assert_eq!(handler.extract(&signed).unwrap().as_deref(), Some(ENVELOPE));

    let replacement = r#"{"schemaVersion":2,"kind":"mp3-replacement"}"#;
    let replaced = handler.embed(&signed, replacement).unwrap();
    assert_eq!(handler.extract(&replaced).unwrap().as_deref(), Some(replacement));
    assert_eq!(handler.strip(&replaced).unwrap(), original);

    let mut appended = signed.clone();
    appended.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
    assert!(handler.extract(&appended).unwrap().is_some());
    let mut expected = original;
    expected.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
    assert_eq!(handler.strip(&appended).unwrap(), expected);
    assert_eq!(
        assert_canonical(&handler, &appended, ENVELOPE),
        CanonicalResult::Ok { original: expected.clone() }
    );

    let malformed = b"ID3\x03\x00\x00\x7f\x7f\x7f\x7f";
    assert!(handler.extract(malformed).unwrap().is_none());
    let _ = handler.strip(malformed).unwrap();
}

fn mp4_box(kind: &str, data: &[u8]) -> Vec<u8> {
    let size = u32::try_from(data.len() + 8).unwrap();
    let mut bytes = size.to_be_bytes().to_vec();
    bytes.extend_from_slice(kind.as_bytes());
    bytes.extend_from_slice(data);
    bytes
}

fn minimal_mp4() -> Vec<u8> {
    let mut bytes = mp4_box("ftyp", b"isom\0\0\0\0");
    bytes.extend_from_slice(&mp4_box("moov", &mp4_box("free", &[])));
    bytes
}

#[test]
fn mp4_moov_udta_metadata_roundtrips_and_malformed_box_sizes_stay_bounded() {
    let handler = Mp4Handler;
    let original = minimal_mp4();
    let signed = handler.embed(&original, ENVELOPE).unwrap();
    assert_eq!(handler.extract(&signed).unwrap().as_deref(), Some(ENVELOPE));
    assert_eq!(handler.strip(&signed).unwrap(), original);

    let replacement = r#"{"schemaVersion":2,"kind":"mp4-replacement"}"#;
    let replaced = handler.embed(&signed, replacement).unwrap();
    assert_eq!(handler.extract(&replaced).unwrap().as_deref(), Some(replacement));
    assert_eq!(handler.strip(&replaced).unwrap(), original);

    let mut malformed = b"\x00\x00\x01\x00ftyp".to_vec();
    malformed.extend_from_slice(b"isom");
    let signed_malformed = handler.embed(&malformed, ENVELOPE).unwrap();
    assert_eq!(handler.extract(&signed_malformed).unwrap().as_deref(), Some(ENVELOPE));
    assert_eq!(handler.strip(&signed_malformed).unwrap(), malformed);
}

fn minimal_flac() -> Vec<u8> {
    let mut bytes = b"fLaC".to_vec();
    bytes.extend_from_slice(&[0x80, 0, 0, 34]);
    bytes.extend_from_slice(&[0u8; 34]);
    bytes.extend_from_slice(&[0xff, 0xf8, 1, 2, 3]);
    bytes
}

#[test]
fn flac_application_metadata_roundtrips_and_truncated_metadata_is_rejected_safely() {
    let handler = FlacHandler;
    let original = minimal_flac();
    let signed = handler.embed(&original, ENVELOPE).unwrap();
    assert_eq!(handler.extract(&signed).unwrap().as_deref(), Some(ENVELOPE));
    assert_eq!(handler.strip(&signed).unwrap(), original);

    let mut malformed = b"fLaC".to_vec();
    malformed.extend_from_slice(&[0x80, 0xff, 0xff, 0xff]);
    assert!(handler.extract(&malformed).unwrap().is_none());
    assert_eq!(handler.strip(&malformed).unwrap(), malformed);
}

#[test]
fn matroska_trailer_roundtrips_and_rejects_trailing_mutation() {
    let handler = MkvHandler;
    let original = vec![0x1a, 0x45, 0xdf, 0xa3, 0x42, 0x86, 0x81, 0x01];
    let signed = handler.embed(&original, ENVELOPE).unwrap();
    assert_eq!(handler.extract(&signed).unwrap().as_deref(), Some(ENVELOPE));
    assert_eq!(handler.strip(&signed).unwrap(), original);

    let mut appended = signed;
    appended.push(b'!');
    assert!(handler.extract(&appended).unwrap().is_none());
}

#[test]
fn unsupported_mime_hints_do_not_override_builtin_content_detection() {
    let unsupported = Some("application/x-majik-signature-unsupported");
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
        assert!(
            !handler.can_handle(&[], unsupported),
            "{} must not claim an unrelated MIME hint for empty input",
            handler.name()
        );
    }

    // A correct content signature remains authoritative even if the caller's
    // MIME hint is absent or unrelated.
    assert!(PdfHandler.can_handle(b"%PDF-1.7", unsupported));
    assert!(PngHandler.can_handle(PNG_SIGNATURE, unsupported));
    assert!(JpegHandler.can_handle(&minimal_jpeg(), unsupported));
    assert!(Mp3Handler.can_handle(b"ID3\x03\x00\x00\x00\x00\x00\x00", unsupported));
    assert!(FlacHandler.can_handle(b"fLaC", unsupported));
    assert!(WavHandler.can_handle(&minimal_wav(), unsupported));
    assert!(Mp4Handler.can_handle(&minimal_mp4(), unsupported));
    assert!(MkvHandler.can_handle(&[0x1a, 0x45, 0xdf, 0xa3, 0x42, 0x86, 0x81, 0x01], unsupported));
    assert!(OfficeHandler.can_handle(&odf_archive("application/vnd.oasis.opendocument.text"), unsupported));
}

#[test]
fn built_in_content_detection_survives_every_other_declared_mime_hint() {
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
    let content_cases: [(&dyn FormatHandler, Vec<u8>); 9] = [
        (&PdfHandler, b"%PDF-1.7\n".to_vec()),
        (&PngHandler, minimal_png()),
        (&JpegHandler, minimal_jpeg()),
        (&WavHandler, minimal_wav()),
        (&Mp3Handler, minimal_mp3()),
        (&Mp4Handler, minimal_mp4()),
        (&FlacHandler, minimal_flac()),
        (&MkvHandler, vec![0x1a, 0x45, 0xdf, 0xa3, 0x42, 0x86, 0x81, 0x01]),
        (&OfficeHandler, odf_archive("application/vnd.oasis.opendocument.text")),
    ];

    for (content_handler, bytes) in &content_cases {
        for mime_owner in handlers {
            for mime in mime_owner.supported_mime_types() {
                if content_handler.supported_mime_types().contains(mime) {
                    continue;
                }
                assert!(
                    content_handler.can_handle(bytes, Some(mime)),
                    "{} content must remain detectable when hinted as unrelated MIME {mime}",
                    content_handler.name()
                );
            }
        }
    }
}

#[test]
fn every_builtin_handler_roundtrips_through_the_canonical_signed_form() {
    let odf = odf_archive("application/vnd.oasis.opendocument.text");
    let cases: [(&dyn FormatHandler, Vec<u8>); 10] = [
        (&TextHandler, b"Canonical text document\n".to_vec()),
        (&PdfHandler, b"%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF\n".to_vec()),
        (&PngHandler, minimal_png()),
        (&JpegHandler, minimal_jpeg()),
        (&WavHandler, minimal_wav()),
        (&Mp3Handler, minimal_mp3()),
        (&Mp4Handler, minimal_mp4()),
        (&FlacHandler, minimal_flac()),
        (&MkvHandler, vec![0x1a, 0x45, 0xdf, 0xa3, 0x42, 0x86, 0x81, 0x01]),
        (&OfficeHandler, odf),
    ];

    for (handler, original) in cases {
        let signed = handler.embed(&original, ENVELOPE).unwrap_or_else(|error| {
            panic!("{} failed to embed its canonical fixture: {error}", handler.name())
        });
        assert_eq!(
            handler.extract(&signed).unwrap().as_deref(),
            Some(ENVELOPE),
            "{} must extract the envelope it embedded",
            handler.name()
        );
        assert_eq!(
            assert_canonical(handler, &signed, ENVELOPE),
            CanonicalResult::Ok { original: original.clone() },
            "{} must reproduce byte-for-byte canonical signed output",
            handler.name()
        );
        assert_eq!(
            handler.strip(&signed).unwrap(),
            original,
            "{} must strip back to the exact original bytes",
            handler.name()
        );
    }
}

#[test]
fn pdf_legacy_append_and_prepend_mutations_are_not_misclassified_as_canonical() {
    let handler = PdfHandler;
    let original = b"%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF\n".to_vec();
    let signed = handler.embed(&original, ENVELOPE).unwrap();

    let mut appended = signed.clone();
    appended.extend_from_slice(b"\npost-signature incremental update");
    assert!(handler.extract(&appended).unwrap().is_none());
    assert!(handler.diagnose(&appended).is_some());
    assert_eq!(handler.strip(&appended).unwrap(), appended);

    let mut prepended = b"prefix bytes before the PDF header".to_vec();
    prepended.extend_from_slice(&signed);
    assert_eq!(handler.extract(&prepended).unwrap().as_deref(), Some(ENVELOPE));
    let mut expected = b"prefix bytes before the PDF header".to_vec();
    expected.extend_from_slice(&original);
    assert_eq!(handler.strip(&prepended).unwrap(), expected);
}

#[test]
fn jpeg_legacy_trailing_bytes_survive_signature_stripping() {
    let handler = JpegHandler;
    let original = minimal_jpeg();
    let signed = handler.embed(&original, ENVELOPE).unwrap();
    let mut appended = signed;
    appended.extend_from_slice(&[0xaa, 0xbb, 0xcc]);

    assert_eq!(handler.extract(&appended).unwrap().as_deref(), Some(ENVELOPE));
    let mut expected = original;
    expected.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
    assert_eq!(handler.strip(&appended).unwrap(), expected);
}

#[test]
fn wav_legacy_chunk_append_is_preserved_when_signature_metadata_is_removed() {
    let handler = WavHandler;
    let original = minimal_wav();
    let signed = handler.embed(&original, ENVELOPE).unwrap();
    let mut appended = signed;
    appended.extend_from_slice(b"JUNK\0\0\0\0");

    assert_eq!(handler.extract(&appended).unwrap().as_deref(), Some(ENVELOPE));
    let stripped = handler.strip(&appended).unwrap();
    let mut expected = original;
    let old_riff_size = u32::from_le_bytes(expected[4..8].try_into().unwrap());
    expected[4..8].copy_from_slice(&(old_riff_size + 8).to_le_bytes());
    expected.extend_from_slice(b"JUNK\0\0\0\0");
    assert_eq!(stripped, expected);
}

#[test]
fn mp3_legacy_audio_append_is_preserved_by_strip_and_canonicalization() {
    let handler = Mp3Handler;
    let original = minimal_mp3();
    let signed = handler.embed(&original, ENVELOPE).unwrap();

    for trailing in [&[0xaa][..], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee][..]] {
        let mut appended = signed.clone();
        appended.extend_from_slice(trailing);
        assert_eq!(handler.extract(&appended).unwrap().as_deref(), Some(ENVELOPE));

        let mut expected = original.clone();
        expected.extend_from_slice(trailing);
        assert_eq!(handler.strip(&appended).unwrap(), expected);
        assert_eq!(
            assert_canonical(&handler, &appended, ENVELOPE),
            CanonicalResult::Ok { original: expected }
        );
    }
}

#[test]
fn office_zip_legacy_trailing_bytes_are_handled_without_losing_package_entries() {
    let handler = OfficeHandler;
    let original = odf_archive("application/vnd.oasis.opendocument.text");
    let signed = handler.embed(&original, ENVELOPE).unwrap();

    for trailing_len in [1, 100] {
        let mut appended = signed.clone();
        appended.extend(std::iter::repeat_n(0xa5, trailing_len));

        let extracted = handler.extract(&appended).unwrap();
        assert_eq!(extracted.as_deref(), Some(ENVELOPE), "trailing bytes: {trailing_len}");
        let stripped = handler.strip(&appended).unwrap();
        assert_eq!(stripped, original, "strip must restore canonical package bytes");
        let names = majik_signature::core::embed::zipio::list_names(&stripped).unwrap();
        assert!(names.contains(&"mimetype".to_string()));
        assert!(names.contains(&"content.xml".to_string()));
        assert!(!names.contains(&"majik-signature.json".to_string()));
    }
}

#[test]
fn png_legacy_post_iend_chunk_is_preserved_and_canonicalized() {
    let handler = PngHandler;
    let original = minimal_png();
    let signed = handler.embed(&original, ENVELOPE).unwrap();

    let data = b"legacy text";
    let mut chunk = (data.len() as u32).to_be_bytes().to_vec();
    chunk.extend_from_slice(b"tEXt");
    chunk.extend_from_slice(data);
    chunk.extend_from_slice(&0u32.to_be_bytes()); // CRC is not validated by this handler.
    let mut appended = signed;
    appended.extend_from_slice(&chunk);

    assert_eq!(handler.extract(&appended).unwrap().as_deref(), Some(ENVELOPE));
    let mut expected = original;
    expected.extend_from_slice(&chunk);
    assert_eq!(handler.strip(&appended).unwrap(), expected);
    assert_eq!(assert_canonical(&handler, &appended, ENVELOPE), CanonicalResult::Ok { original: expected });
}

#[test]
fn mp4_legacy_trailing_bytes_are_preserved_by_strip_and_canonicalization() {
    let handler = Mp4Handler;
    let original = minimal_mp4();
    let signed = handler.embed(&original, ENVELOPE).unwrap();
    let mut appended = signed;
    appended.extend_from_slice(&[0x00, 0x01, 0xaa, 0xbb, 0xcc]);

    assert_eq!(handler.extract(&appended).unwrap().as_deref(), Some(ENVELOPE));
    let mut expected = original;
    expected.extend_from_slice(&[0x00, 0x01, 0xaa, 0xbb, 0xcc]);
    assert_eq!(handler.strip(&appended).unwrap(), expected);
    assert_eq!(assert_canonical(&handler, &appended, ENVELOPE), CanonicalResult::Ok { original: expected });
}

#[test]
fn flac_legacy_audio_append_is_preserved_by_strip_and_canonicalization() {
    let handler = FlacHandler;
    let original = minimal_flac();
    let signed = handler.embed(&original, ENVELOPE).unwrap();
    let mut appended = signed;
    appended.extend_from_slice(&[0x04, 0x05, 0x06]);

    assert_eq!(handler.extract(&appended).unwrap().as_deref(), Some(ENVELOPE));
    let mut expected = original;
    expected.extend_from_slice(&[0x04, 0x05, 0x06]);
    assert_eq!(handler.strip(&appended).unwrap(), expected);
    assert_eq!(assert_canonical(&handler, &appended, ENVELOPE), CanonicalResult::Ok { original: expected });
}

#[test]
fn matroska_trailing_bytes_invalidate_the_signature_trailer_without_lossy_strip() {
    let handler = MkvHandler;
    let original = vec![0x1a, 0x45, 0xdf, 0xa3, 0x42, 0x86, 0x81, 0x01];
    let signed = handler.embed(&original, ENVELOPE).unwrap();
    let mut appended = signed;
    appended.extend_from_slice(b"post-signature bytes");

    assert!(handler.extract(&appended).unwrap().is_none());
    assert_eq!(handler.strip(&appended).unwrap(), appended);
}
