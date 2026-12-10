use majik_signature::core::embed::handlers::TextHandler;
use majik_signature::core::embed::types::FormatHandler;

const SIGNATURE: &str = r#"{"schemaVersion":2,"kind":"text-handler-test"}"#;
const BEGIN: &[u8] = b"<!-- MAJIK-SIGNATURE-BEGIN -->\n";
const END: &[u8] = b"\n<!-- MAJIK-SIGNATURE-END -->\n";
const BASE64_ALPHABET: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn handler() -> TextHandler {
    TextHandler
}

fn embed(input: &[u8]) -> Vec<u8> {
    handler().embed(input, SIGNATURE).unwrap()
}

#[test]
fn text_marker_planting_inside_source_is_not_treated_as_the_signature_block() {
    let original = b"source before\n<!-- MAJIK-SIGNATURE-BEGIN -->\nplanted marker\n<!-- MAJIK-SIGNATURE-END -->\nsource after";

    let signed = embed(original);

    assert_eq!(handler().extract(&signed).unwrap().as_deref(), Some(SIGNATURE));
    assert_eq!(handler().strip(&signed).unwrap(), original);
    assert_eq!(handler().diagnose(&signed), None);
}

#[test]
fn text_bom_and_invalid_utf8_source_bytes_round_trip_exactly() {
    let cases: &[&[u8]] = &[
        b"\xEF\xBB\xBF<html><body>UTF-8 BOM</body></html>",
        b"plain text with invalid bytes: \xFF\xFE\x80\xC0",
        b"\xEF\xBB\xBF\xFF\x80<!-- marker-like source -->\xFE",
    ];

    for original in cases {
        let signed = embed(original);
        assert_eq!(handler().strip(&signed).unwrap(), *original);
        assert_eq!(handler().extract(&signed).unwrap().as_deref(), Some(SIGNATURE));
    }
}

#[test]
fn text_source_bytes_are_not_normalized_to_unicode_replacement_characters() {
    let original = b"before-\x80-after";
    let signed = embed(original);
    let restored = handler().strip(&signed).unwrap();
    assert_eq!(restored, original);

    let replacement_char = "before-\u{FFFD}-after".as_bytes();
    let replaced_file = embed(replacement_char);
    let replaced_source = handler().strip(&replaced_file).unwrap();

    assert_ne!(replaced_source, original);
    assert_eq!(replaced_source, replacement_char);
}

#[test]
fn text_signature_block_requires_exact_line_endings_and_end_of_file() {
    let valid = embed(b"line-ending fixture");

    let mut trailing_lf = valid.clone();
    trailing_lf.push(b'\n');
    assert!(handler().extract(&trailing_lf).unwrap().is_none());
    assert_eq!(handler().strip(&trailing_lf).unwrap(), trailing_lf);
    assert!(handler().diagnose(&trailing_lf).is_some());

    let valid_text = String::from_utf8(valid).unwrap();
    let crlf = valid_text.replace('\n', "\r\n").into_bytes();
    assert!(handler().extract(&crlf).unwrap().is_none());
    assert_eq!(handler().strip(&crlf).unwrap(), crlf);
    assert!(handler().diagnose(&crlf).is_some());
}

#[test]
fn text_diagnose_is_silent_for_unsigned_and_well_formed_files() {
    assert_eq!(handler().diagnose(b"ordinary unsigned text"), None);
    assert_eq!(handler().diagnose(&embed(b"valid text")), None);

    let mut damaged = embed(b"valid text");
    damaged.extend_from_slice(b"appended after the signature");
    assert!(handler().diagnose(&damaged).is_some());
}

#[test]
fn text_noncanonical_base64_payload_is_rejected() {
    // Eleven ASCII bytes produce one Base64 padding byte; the final data
    // sextet has two unused low bits that must remain zero.
    let mut signed = handler().embed(b"prefix", r#"{"ok":true}"#).unwrap();
    let payload_start = signed
        .windows(BEGIN.len())
        .position(|window| window == BEGIN)
        .expect("begin marker")
        + BEGIN.len();
    let payload_end = signed
        .windows(END.len())
        .rposition(|window| window == END)
        .expect("end marker");
    let last_data_byte = (payload_start..payload_end)
        .rev()
        .find(|index| signed[*index] != b'=')
        .expect("Base64 data");
    let alphabet_index = BASE64_ALPHABET
        .iter()
        .position(|byte| *byte == signed[last_data_byte])
        .expect("Base64 alphabet character");

    assert_eq!(alphabet_index % 4, 0);
    signed[last_data_byte] = BASE64_ALPHABET[alphabet_index + 1];

    assert!(handler().extract(&signed).unwrap().is_none());
    assert!(handler().diagnose(&signed).is_some());
}

#[test]
fn text_embedding_round_trips_a_deterministic_arbitrary_byte_corpus() {
    for length in 0..=384 {
        let mut original = (0..length)
            .map(|index| ((index * 131 + length * 17) & 0xff) as u8)
            .collect::<Vec<_>>();
        original.extend_from_slice(b"\xEF\xBB\xBF\n<!-- MAJIK-SIGNATURE-BEGIN -->\0\xFF");

        let signed = embed(&original);
        assert_eq!(handler().extract(&signed).unwrap().as_deref(), Some(SIGNATURE));
        assert_eq!(handler().strip(&signed).unwrap(), original);
    }
}

#[test]
fn text_handler_accepts_text_mimes_but_not_unknown_binary_defaults() {
    let h = handler();
    assert!(h.can_handle(b"", Some("text/x-custom")));
    assert!(h.can_handle(b"", Some("application/json")));
    assert!(!h.can_handle(b"", None));
    assert!(!h.can_handle(b"", Some("")));
    assert!(!h.can_handle(b"", Some("application/octet-stream")));
    assert!(!h.can_handle(b"", Some("application/pdf")));
}

#[test]
fn text_handler_rejects_non_latin1_signature_json_like_javascript_btoa() {
    let error = handler().embed(b"content", r#"{"label":"☃"}"#).unwrap_err();
    assert!(error.to_string().contains("outside Latin-1"));
}
