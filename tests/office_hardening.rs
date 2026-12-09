//! Adversarial regression tests for the Office/ODF ZIP handler.

use majik_signature::core::embed::canonical::{assert_canonical, CanonicalResult};
use majik_signature::core::embed::handlers::office::OfficeHandler;
use majik_signature::core::embed::types::FormatHandler;
use majik_signature::core::embed::zipio::{zip_stored, ZipEntries, MAX_UNZIPPED_BYTES};

const ENVELOPE: &str = r#"{"version":2,"signatures":[]}"#;

fn office_archive() -> Vec<u8> {
    let mut entries = ZipEntries::new();
    entries.set("[Content_Types].xml".into(), b"<Types/>".to_vec());
    entries.set("word/document.xml".into(), b"<document/>".to_vec());
    entries.set("word/_rels/document.xml.rels".into(), b"<Relationships/>".to_vec());
    zip_stored(&entries).unwrap()
}

fn read_u16(bytes: &[u8], offset: usize) -> usize {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]]) as usize
}

fn read_u32(bytes: &[u8], offset: usize) -> usize {
    u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]]) as usize
}

fn entry_name_offsets(bytes: &[u8], wanted_name: &[u8]) -> (usize, usize, usize) {
    let eocd = bytes.len() - 22;
    let central = read_u32(bytes, eocd + 16);
    let entry_count = read_u16(bytes, eocd + 10);
    let mut cursor = central;
    for _ in 0..entry_count {
        assert_eq!(&bytes[cursor..cursor + 4], b"PK\\x01\\x02");
        let name_len = read_u16(bytes, cursor + 28);
        let extra_len = read_u16(bytes, cursor + 30);
        let comment_len = read_u16(bytes, cursor + 32);
        let name_offset = cursor + 46;
        if &bytes[name_offset..name_offset + name_len] == wanted_name {
            let local = read_u32(bytes, cursor + 42);
            return (local + 30, name_offset, name_len);
        }
        cursor += 46 + name_len + extra_len + comment_len;
    }
    panic!("ZIP fixture entry not found");
}

fn duplicate_office_entry_archive() -> Vec<u8> {
    let mut entries = ZipEntries::new();
    // Same-length names allow mutation without changing any ZIP header offsets.
    entries.set("word/document.xml".into(), b"<first/>".to_vec());
    entries.set("word/documenT.xml".into(), b"<second/>".to_vec());
    let mut bytes = zip_stored(&entries).unwrap();
    let (first_local, _, name_len) = entry_name_offsets(&bytes, b"word/document.xml");
    let (second_local, second_central, second_name_len) = entry_name_offsets(&bytes, b"word/documenT.xml");
    assert_eq!(name_len, second_name_len);
    let first_name = bytes[first_local..first_local + name_len].to_vec();
    bytes[second_local..second_local + name_len].copy_from_slice(&first_name);
    bytes[second_central..second_central + name_len].copy_from_slice(&first_name);
    bytes
}

fn set_entry_uncompressed_size(bytes: &mut [u8], entry_name: &[u8], size: u32) {
    let (_, central_name, name_len) = entry_name_offsets(bytes, entry_name);
    let eocd = bytes.len() - 22;
    let central = read_u32(bytes, eocd + 16) as usize;
    let entry_count = read_u16(bytes, eocd + 10);
    let mut cursor = central;
    for _ in 0..entry_count {
        let current_name_len = read_u16(bytes, cursor + 28);
        let extra_len = read_u16(bytes, cursor + 30);
        let comment_len = read_u16(bytes, cursor + 32);
        if cursor + 46 == central_name && current_name_len == name_len {
            let local = read_u32(bytes, cursor + 42) as usize;
            bytes[cursor + 24..cursor + 28].copy_from_slice(&size.to_le_bytes());
            bytes[local + 22..local + 26].copy_from_slice(&size.to_le_bytes());
            return;
        }
        cursor += 46 + current_name_len + extra_len + comment_len;
    }
    panic!("ZIP fixture entry not found");
}
#[test]
fn office_zip_roundtrips_and_remains_canonical() {
    let handler = OfficeHandler;
    let source = office_archive();
    assert!(handler.can_handle(&source, None));

    let embedded = handler.embed(&source, ENVELOPE).unwrap();
    assert_eq!(handler.extract(&embedded).unwrap().as_deref(), Some(ENVELOPE));
    assert!(matches!(assert_canonical(&handler, &embedded, ENVELOPE), CanonicalResult::Ok { .. }));
}

#[test]
fn office_handler_does_not_claim_a_generic_zip() {
    let handler = OfficeHandler;
    let mut entries = ZipEntries::new();
    entries.set("notes/readme.txt".into(), b"plain ZIP".to_vec());
    let plain_zip = zip_stored(&entries).unwrap();
    assert!(!handler.can_handle(&plain_zip, None));
}

#[test]
fn office_handler_rejects_duplicate_package_entry_names() {
    let handler = OfficeHandler;
    let duplicate = duplicate_office_entry_archive();
    assert!(!handler.can_handle(&duplicate, None));
    assert!(handler.embed(&duplicate, ENVELOPE).is_err());
}

#[test]
fn office_sniffing_does_not_inflate_an_oversized_entry_but_embedding_rejects_it() {
    let handler = OfficeHandler;
    let mut entries = ZipEntries::new();
    entries.set("[Content_Types].xml".into(), b"<Types/>".to_vec());
    entries.set("word/document.xml".into(), b"<document/>".to_vec());
    entries.set("large.bin".into(), b"small compressed bytes".to_vec());
    let mut archive = zip_stored(&entries).unwrap();
    set_entry_uncompressed_size(&mut archive, b"large.bin", u32::try_from(MAX_UNZIPPED_BYTES + 1).unwrap());

    assert!(handler.can_handle(&archive, None));
    assert!(handler.embed(&archive, ENVELOPE).is_err());
}

#[test]
fn trailing_bytes_cannot_become_part_of_a_canonical_office_signature() {
    let handler = OfficeHandler;
    let embedded = handler.embed(&office_archive(), ENVELOPE).unwrap();
    let mut tailed = embedded.clone();
    tailed.extend_from_slice(&[0x41; 50]);

    if let Some(raw) = handler.extract(&tailed).unwrap() {
        assert!(matches!(assert_canonical(&handler, &tailed, &raw), CanonicalResult::Err { .. }));
    } else {
        // Refusing to recognize the non-canonical ZIP is equally fail-closed.
        assert!(handler.extract(&tailed).unwrap().is_none());
    }
}
