//! Port of the TypeScript 2.0.2 file-handler mutation matrix.
//!
//! Each attack must either fail canonical signed-form validation or leave a
//! different unsigned byte string. Detached preparation must never silently
//! discard a malformed signature-shaped block.

use majik_signature::core::embed::canonical::{
    assert_canonical, prepare_detached_bytes, CanonicalResult, DetachedPrepareOptions,
};
use majik_signature::core::embed::handlers::{
    FlacHandler, JpegHandler, MkvHandler, Mp3Handler, Mp4Handler, MsixHandler, OfficeHandler, PdfHandler,
    PngHandler, TextHandler, WavHandler,
};
use majik_signature::core::embed::types::FormatHandler;
use majik_signature::core::embed::zipio::{zip_stored, ZipEntries};
use majik_signature::core::errors::{MajikSignatureError, MajikSignatureResult};

const ENVELOPE: &str = r#"{"version":2,"kind":"handler-mutation-matrix"}"#;
const BEGIN: &[u8] = b"<!-- MAJIK-SIGNATURE-BEGIN -->";
const END: &[u8] = b"<!-- MAJIK-SIGNATURE-END -->";
const PDF_MAGIC: &[u8] = b"\n%%MajikSig%%\n";

fn append(bytes: &[u8], count: usize, value: u8) -> Vec<u8> {
    let mut output = bytes.to_vec();
    output.extend(std::iter::repeat_n(value, count));
    output
}

fn prepend(bytes: &[u8], prefix: &[u8]) -> Vec<u8> {
    let mut output = prefix.to_vec();
    output.extend_from_slice(bytes);
    output
}

fn minimal_pdf() -> Vec<u8> {
    b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\nstartxref\n0\n%%EOF\n".to_vec()
}

fn minimal_jpeg() -> Vec<u8> {
    vec![0xff, 0xd8, 0xff, 0xe0, 0x00, 0x04, 0x00, 0x00, 0xff, 0xd9]
}

fn jpeg_app15(payload: &[u8]) -> Vec<u8> {
    let mut data = b"MAJIK\0".to_vec();
    data.extend_from_slice(payload);
    let length = u16::try_from(data.len() + 2).unwrap();
    let mut segment = vec![0xff, 0xef];
    segment.extend_from_slice(&length.to_be_bytes());
    segment.extend_from_slice(&data);
    segment
}

fn minimal_wav() -> Vec<u8> {
    let mut bytes = b"RIFF".to_vec();
    bytes.extend_from_slice(&(4u32 + 8 + 4).to_le_bytes());
    bytes.extend_from_slice(b"WAVEdata");
    bytes.extend_from_slice(&4u32.to_le_bytes());
    bytes.extend_from_slice(&[1, 2, 3, 4]);
    bytes
}

fn minimal_mp3() -> Vec<u8> {
    let mut bytes = b"ID3".to_vec();
    // ID3v2.3 tag size 13 bytes: one small TIT2 frame plus padding.
    bytes.extend_from_slice(&[3, 0, 0, 0, 0, 0, 13]);
    bytes.extend_from_slice(b"TIT2");
    bytes.extend_from_slice(&3u32.to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 0, b'h', b'i']);
    bytes.extend_from_slice(&[0xff, 0xfb, 0x90, 0x00, 1, 2, 3, 4]);
    bytes
}

fn mp3_grow_id3_tag_by_four(bytes: &[u8]) -> Vec<u8> {
    let size = ((bytes[6] as usize & 0x7f) << 21)
        | ((bytes[7] as usize & 0x7f) << 14)
        | ((bytes[8] as usize & 0x7f) << 7)
        | (bytes[9] as usize & 0x7f);
    let mut output = bytes[..10 + size].to_vec();
    output.extend_from_slice(&[0, 0, 0, 0]);
    output.extend_from_slice(&bytes[10 + size..]);
    let next = size + 4;
    output[6] = ((next >> 21) & 0x7f) as u8;
    output[7] = ((next >> 14) & 0x7f) as u8;
    output[8] = ((next >> 7) & 0x7f) as u8;
    output[9] = (next & 0x7f) as u8;
    output
}

fn office_package() -> Vec<u8> {
    let mut entries = ZipEntries::new();
    entries.set("[Content_Types].xml".into(), b"<Types/>".to_vec());
    entries.set("word/document.xml".into(), b"<w:document>Amount due: 100</w:document>".to_vec());
    zip_stored(&entries).unwrap()
}

fn assert_embedded_attack_rejected(
    handler: &dyn FormatHandler,
    source: &[u8],
    label: &str,
    mutate: impl FnOnce(Vec<u8>) -> Vec<u8>,
) {
    let unsigned = handler.strip(source).unwrap();
    let signed = handler.embed(&unsigned, ENVELOPE).unwrap();
    let mutated = mutate(signed);
    let accepted = match assert_canonical(handler, &mutated, ENVELOPE) {
        CanonicalResult::Ok { original } => original == unsigned,
        CanonicalResult::Err { .. } => false,
    };
    assert!(!accepted, "{}: mutation must not be accepted as the original signed bytes", label);
}



fn minimal_png() -> Vec<u8> {
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    for (kind, data) in [("IHDR", vec![0u8; 13]), ("IDAT", vec![1, 2, 3]), ("IEND", vec![])] {
        bytes.extend_from_slice(&(data.len() as u32).to_be_bytes());
        bytes.extend_from_slice(kind.as_bytes());
        bytes.extend_from_slice(&data);
        bytes.extend_from_slice(&[0, 0, 0, 0]);
    }
    bytes
}

fn odf_archive(mime: &str) -> Vec<u8> {
    let mut entries = ZipEntries::new();
    entries.set("mimetype".into(), mime.as_bytes().to_vec());
    entries.set("content.xml".into(), b"<office:document-content/>".to_vec());
    zip_stored(&entries).unwrap()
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

fn minimal_flac() -> Vec<u8> {
    let mut bytes = b"fLaC".to_vec();
    bytes.extend_from_slice(&[0x80, 0, 0, 34]);
    bytes.extend_from_slice(&[0u8; 34]);
    bytes.extend_from_slice(&[0xff, 0xf8, 1, 2, 3]);
    bytes
}

fn minimal_mkv() -> Vec<u8> {
    vec![0x1a, 0x45, 0xdf, 0xa3, 0x42, 0x86, 0x81, 0x01]
}

fn mutate_embedded_envelope(mut signed: Vec<u8>) -> Vec<u8> {
    let offset = signed
        .windows(ENVELOPE.len())
        .position(|window| window == ENVELOPE.as_bytes())
        .expect("format must store the envelope JSON bytes verbatim");
    // Change a byte inside the final JSON string value while keeping the
    // metadata field structurally parseable.
    signed[offset + ENVELOPE.len() - 3] ^= 1;
    signed
}

fn validate_json_envelope(raw: &str) -> MajikSignatureResult<()> {
    serde_json::from_str::<serde_json::Value>(raw)
        .map(|_| ())
        .map_err(|_| MajikSignatureError::serialization("Invalid detached signature envelope JSON"))
}

fn assert_detached_attack_rejected(
    handler: &dyn FormatHandler,
    source: &[u8],
    label: &str,
    mutate: impl FnOnce(Vec<u8>) -> Vec<u8>,
) {
    let canonical_source = handler.strip(source).unwrap();
    let mutated = mutate(source.to_vec());
    let options =
        DetachedPrepareOptions { require_canonical: false, validate_envelope: &validate_json_envelope };
    let accepted = matches!(
        prepare_detached_bytes(handler, &mutated, &options),
        Ok(CanonicalResult::Ok { original }) if original == canonical_source
    );
    assert!(
        !accepted,
        "{}: detached preparation must not normalize the mutation back to the signed source",
        label
    );
}

#[test]
fn text_handler_rejects_the_typescript_embedded_mutation_families() {
    let handler = TextHandler;
    let source = b"# Invoice 4471\n\nAmount due: USD 100.00\nPay to: Acme Ltd\n";

    assert_embedded_attack_rejected(&handler, source, "append one byte", |signed| append(&signed, 1, b'A'));
    assert_embedded_attack_rejected(&handler, source, "append 100 bytes", |signed| {
        append(&signed, 100, b'A')
    });
    assert_embedded_attack_rejected(&handler, source, "prepend one byte", |signed| prepend(&signed, b"A"));
    assert_embedded_attack_rejected(&handler, source, "append whitespace", |signed| {
        append(&signed, 1, b'\n')
    });
    assert_embedded_attack_rejected(&handler, source, "append lone BEGIN marker", |signed| {
        let mut marker = b"\n\n".to_vec();
        marker.extend_from_slice(BEGIN);
        marker.extend_from_slice(b"\nhidden");
        [signed, marker].concat()
    });
    assert_embedded_attack_rejected(&handler, source, "append second well-formed block", |signed| {
        let mut block = b"\n\n".to_vec();
        block.extend_from_slice(BEGIN);
        block.extend_from_slice(b"\nQUJD\n");
        block.extend_from_slice(END);
        block.extend_from_slice(b"\n");
        [signed, block].concat()
    });
    assert_embedded_attack_rejected(&handler, source, "prepend UTF-8 BOM", |signed| {
        prepend(&signed, b"\xef\xbb\xbf")
    });
}

#[test]
fn pdf_handler_rejects_appends_and_preserves_prepend_as_changed_content() {
    let handler = PdfHandler;
    let source = minimal_pdf();

    assert_embedded_attack_rejected(&handler, &source, "append one byte", |signed| append(&signed, 1, b'A'));
    assert_embedded_attack_rejected(&handler, &source, "append 100 bytes", |signed| {
        append(&signed, 100, b'A')
    });
    assert_embedded_attack_rejected(&handler, &source, "prepend one byte", |signed| prepend(&signed, b"A"));

    assert_detached_attack_rejected(&handler, &source, "append PDF incremental update", |mut mutated| {
        mutated.extend_from_slice(PDF_MAGIC);
        mutated.extend_from_slice(b"2 0 obj<</Evil true>>endobj\nxref\ntrailer<<>>\nstartxref\n99\n%%EOF\n");
        mutated
    });
}

#[test]
fn jpeg_handler_rejects_duplicate_app15_and_generic_byte_mutations() {
    let handler = JpegHandler;
    let source = minimal_jpeg();

    assert_embedded_attack_rejected(&handler, &source, "append one byte", |signed| append(&signed, 1, b'A'));
    assert_embedded_attack_rejected(&handler, &source, "append 100 bytes", |signed| {
        append(&signed, 100, b'A')
    });
    assert_embedded_attack_rejected(&handler, &source, "prepend one byte", |signed| prepend(&signed, b"A"));
    assert_embedded_attack_rejected(&handler, &source, "insert second Majik APP15", |signed| {
        let mut output = signed[..2].to_vec();
        output.extend_from_slice(&jpeg_app15(br#"{"x":1}"#));
        output.extend_from_slice(&signed[2..]);
        output
    });
}

#[test]
fn wav_handler_rejects_riff_size_and_trailing_isig_mutations() {
    let handler = WavHandler;
    let source = minimal_wav();

    assert_embedded_attack_rejected(&handler, &source, "append one byte", |signed| append(&signed, 1, b'A'));
    assert_embedded_attack_rejected(&handler, &source, "append 100 bytes", |signed| {
        append(&signed, 100, b'A')
    });
    assert_embedded_attack_rejected(&handler, &source, "prepend one byte", |signed| prepend(&signed, b"A"));
    assert_embedded_attack_rejected(&handler, &source, "change RIFF size field", |mut signed| {
        signed[4] = signed[4].wrapping_add(8);
        signed
    });
    assert_embedded_attack_rejected(
        &handler,
        &source,
        "append LIST/INFO holding forged ISIG",
        |mut signed| {
            let mut info = b"INFO".to_vec();
            info.extend_from_slice(b"ISIG");
            info.extend_from_slice(&4u32.to_le_bytes());
            info.extend_from_slice(b"evil");
            let mut list = b"LIST".to_vec();
            list.extend_from_slice(&(info.len() as u32).to_le_bytes());
            list.extend_from_slice(&info);
            signed.extend_from_slice(&list);
            signed
        },
    );
}

#[test]
fn mp3_handler_rejects_id3_flags_and_tag_padding_mutations() {
    let handler = Mp3Handler;
    let source = minimal_mp3();

    assert_embedded_attack_rejected(&handler, &source, "append one byte", |signed| append(&signed, 1, b'A'));
    assert_embedded_attack_rejected(&handler, &source, "append 100 bytes", |signed| {
        append(&signed, 100, b'A')
    });
    assert_embedded_attack_rejected(&handler, &source, "prepend one byte", |signed| prepend(&signed, b"A"));
    assert_embedded_attack_rejected(&handler, &source, "set ID3 extended-header flag", |mut signed| {
        signed[5] |= 0x40;
        signed
    });
    assert_embedded_attack_rejected(&handler, &source, "grow ID3 tag by four padding bytes", |signed| {
        mp3_grow_id3_tag_by_four(&signed)
    });
}

#[test]
fn office_handler_rejects_trailing_bytes_and_generic_signed_file_mutations() {
    let handler = OfficeHandler;
    let source = office_package();

    assert_embedded_attack_rejected(&handler, &source, "append one byte", |signed| append(&signed, 1, 0x41));
    assert_embedded_attack_rejected(&handler, &source, "append 100 bytes", |signed| {
        append(&signed, 100, 0x41)
    });
    assert_embedded_attack_rejected(&handler, &source, "append five bytes", |signed| {
        append(&signed, 5, 0x41)
    });
    assert_embedded_attack_rejected(&handler, &source, "prepend one byte", |signed| prepend(&signed, b"A"));
}

#[test]
fn detached_preparation_rejects_signature_shaped_text_and_pdf_mutations() {
    let text = TextHandler;
    let source = b"detached evidence source bytes\n";

    assert_detached_attack_rejected(&text, source, "lone BEGIN marker with junk", |mut mutated| {
        let mut marker = b"\n\n".to_vec();
        marker.extend_from_slice(BEGIN);
        marker.extend_from_slice(b"\nAmount due: USD 900");
        mutated.extend_from_slice(&marker);
        mutated
    });
    assert_detached_attack_rejected(
        &text,
        source,
        "complete marker block with invalid envelope",
        |mut mutated| {
            let mut block = b"\n\n".to_vec();
            block.extend_from_slice(BEGIN);
            block.extend_from_slice(b"\nQUJD\n");
            block.extend_from_slice(END);
            block.extend_from_slice(b"\n");
            mutated.extend_from_slice(&block);
            mutated
        },
    );
    assert_detached_attack_rejected(&text, source, "prepend UTF-8 BOM", |mutated| {
        prepend(&mutated, b"\xef\xbb\xbf")
    });
}

#[test]
fn msix_is_detected_but_embedded_signature_mutation_is_explicitly_unsupported() {
    let handler = MsixHandler;
    let mut entries = ZipEntries::new();
    entries.set("AppxManifest.xml".into(), b"<Package/>".to_vec());
    entries.set("AppxBlockMap.xml".into(), b"<BlockMap/>".to_vec());
    let package = zip_stored(&entries).unwrap();

    for mime in handler.supported_mime_types() {
        assert!(handler.can_handle(&package, Some(mime)), "MSIX must claim {mime}");
    }
    assert!(handler.can_handle(&package, None));
    assert!(handler.can_handle(&package, Some("application/octet-stream")));
    assert!(!handler.can_handle(b"not a package", Some("application/msix")));

    let error = handler.embed(&package, ENVELOPE).unwrap_err();
    assert!(error.to_string().contains("detached"));
    assert_eq!(handler.extract(&package).unwrap(), None);
    assert_eq!(handler.strip(&package).unwrap(), package);
}


#[test]
fn png_odf_mp4_flac_and_matroska_reject_tampered_embedded_envelope_payloads() {
    let cases: [(&dyn FormatHandler, Vec<u8>, &str); 5] = [
        (&PngHandler, minimal_png(), "PNG"),
        (&OfficeHandler, odf_archive("application/vnd.oasis.opendocument.text"), "ODF"),
        (&Mp4Handler, minimal_mp4(), "MP4"),
        (&FlacHandler, minimal_flac(), "FLAC"),
        (&MkvHandler, minimal_mkv(), "Matroska"),
    ];

    for (handler, source, format) in cases {
        assert_embedded_attack_rejected(handler, &source, format, mutate_embedded_envelope);
    }
}
