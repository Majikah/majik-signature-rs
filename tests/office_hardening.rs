//! Adversarial regression tests for the Office/ODF ZIP handler.

use majik_signature::core::embed::canonical::{assert_canonical, CanonicalResult};
use majik_signature::core::embed::handlers::office::OfficeHandler;
use majik_signature::core::embed::types::FormatHandler;
use majik_signature::core::embed::zipio::{
    zip_stored, ZipEntries, MAX_UNZIPPED_BYTES,
};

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
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ]) as usize
}

fn second_entry_offsets(bytes: &[u8]) -> (usize, usize) {
    let eocd = bytes.len() - 22;
    let central = read_u32(bytes, eocd + 16);
    let first_name_len = read_u16(bytes, central + 28);
    let first_extra_len = read_u16(bytes, central + 30);
    let first_comment_len = read_u16(bytes, central + 32);
    let second_central = central + 46 + first_name_len + first_extra_len + first_comment_len;

    let first_local_name_len = read_u16(bytes, 26);
    let first_local_extra_len = read_u16(bytes, 28);
    let first_compressed_size = read_u32(bytes, 18);
    let second_local = 30 + first_local_name_len + first_local_extra_len + first_compressed_size;
    (second_local, second_central)
}

fn duplicate_office_entry_archive() -> Vec<u8> {
    let mut entries = ZipEntries::new();
    // Same-length names allow mutation without changing any ZIP header offsets.
    entries.set("word/document.xml".into(), b"<first/>".to_vec());
    entries.set("word/documenT.xml".into(), b"<second/>".to_vec());
    let mut bytes = zip_stored(&entries).unwrap();
    let (second_local, second_central) = second_entry_offsets(&bytes);
    let name_len = read_u16(&bytes, 26);
    let first_name = bytes[30..30 + name_len].to_vec();
    bytes[second_local + 30..second_local + 30 + name_len].copy_from_slice(&first_name);
    bytes[second_central + 46..second_central + 46 + name_len].copy_from_slice(&first_name);
    bytes
}

fn set_central_uncompressed_size(bytes: &mut [u8], entry_name: &[u8], size: u32) {
    let eocd = bytes.len() - 22;
    let mut offset = read_u32(bytes, eocd + 16);
    let entry_count = read_u16(bytes, eocd + 10);
    for _ in 0..entry_count {
        assert_eq!(&bytes[offset..offset + 4], b"PK\x01\x02");
        let name_len = read_u16(bytes, offset + 28);
        let extra_len = read_u16(bytes, offset + 30);
        let comment_len = read_u16(bytes, offset + 32);
        let name = &bytes[offset + 46..offset + 46 + name_len];
        if name == entry_name {
            bytes[offset + 24..offset + 28].copy_from_slice(&size.to_le_bytes());
            return;
        }
        offset += 46 + name_len + extra_len + comment_len;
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
    assert!(matches!(
        assert_canonical(&handler, &embedded, ENVELOPE),
        CanonicalResult::Ok { .. }
    ));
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
    set_central_uncompressed_size(
        &mut archive,
        b"large.bin",
        u32::try_from(MAX_UNZIPPED_BYTES + 1).unwrap(),
    );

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
        assert!(matches!(
            assert_canonical(&handler, &tailed, &raw),
            CanonicalResult::Err { .. }
        ));
    } else {
        // Refusing to recognize the non-canonical ZIP is equally fail-closed.
        assert!(handler.extract(&tailed).unwrap().is_none());
    }
}
