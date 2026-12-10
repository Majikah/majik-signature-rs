//! V2 MJKSMAP entry builders: buffered/reader parity and fail-closed validation.

mod common;

use std::io::{self, Read};
use std::sync::atomic::AtomicBool;

use common::new_key;
use majik_signature::core::hash::streaming::StreamingHashOptions;
use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
use majik_signature::{
    create_majik_signature_map_entry_v2, create_majik_signature_map_entry_v2_from_reader,
    create_majik_signature_map_v2, HashAlgorithmId, SignOptionsV2,
};

struct ErrorAfterPrefixReader {
    emitted: bool,
}

impl Read for ErrorAfterPrefixReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if !self.emitted {
            self.emitted = true;
            let bytes = b"partial reader bytes";
            let count = bytes.len().min(output.len());
            output[..count].copy_from_slice(&bytes[..count]);
            return Ok(count);
        }
        Err(io::Error::new(\n            io::ErrorKind::Interrupted,\n            "simulated interrupted source",\n        ))
    }
}

struct FragmentedReader<'a> {
    content: &'a [u8],
    offset: usize,
    fragments: &'a [usize],
    next: usize,
}

impl<'a> FragmentedReader<'a> {
    fn new(content: &'a [u8], fragments: &'a [usize]) -> Self {
        Self { content, offset: 0, fragments, next: 0 }
    }
}

impl Read for FragmentedReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.offset >= self.content.len() {
            return Ok(0);
        }
        let requested = self.fragments[self.next % self.fragments.len()];
        self.next += 1;
        let count = requested.min(output.len()).min(self.content.len() - self.offset);
        output[..count].copy_from_slice(&self.content[self.offset..self.offset + count]);
        self.offset += count;
        Ok(count)
    }
}

fn envelope_for(content: &[u8], key_label: &str, hash: HashAlgorithmId) -> MajikSignatureEnvelopeV2 {
    let key = new_key(key_label);
    let options = SignOptionsV2 {
        hash_algorithm: Some(hash),
        timestamp: Some("2026-12-10T00:00:00.000Z".into()),
        ..SignOptionsV2::default()
    };
    let signature = MajikSignatureRecordV2::sign(content, &key, Some(&options)).unwrap();
    MajikSignatureEnvelopeV2::empty().with_signature(&signature).unwrap()
}

#[test]
fn buffered_and_reader_v2_entry_builders_produce_the_same_canonical_entry() {
    let content = b"MJKSMAP readers must commit to the exact file bytes without buffering the whole input.";
    let envelope = envelope_for(content, "mjksmap-builder-v2", HashAlgorithmId::Sha3_512);

    let buffered =
        create_majik_signature_map_entry_v2("docs/report.txt", content, &envelope, Some("text/plain"))
            .unwrap();
    let mut reader = FragmentedReader::new(content, &[1, 31, 2, 7, 3, 64]);
    let mut streaming = StreamingHashOptions {
        total_bytes: Some(content.len() as u64),
        max_bytes: Some(content.len() as u64),
        chunk_size: 64 * 1024,
        ..StreamingHashOptions::default()
    };
    let streamed = create_majik_signature_map_entry_v2_from_reader(
        "docs/report.txt",
        &mut reader,
        &envelope,
        Some("text/plain"),
        Some(&mut streaming),
    )
    .unwrap();

    assert_eq!(serde_json::to_value(streamed).unwrap(), serde_json::to_value(buffered.clone()).unwrap());

    let map = create_majik_signature_map_v2(vec![buffered], Some("2026-12-10T00:01:00.000Z".into())).unwrap();
    assert_eq!(map.to_json().version, 2);
    assert_eq!(map.size(), 1);
    assert!(map.verify_hash().unwrap());
}

#[test]
fn v2_entry_builder_rejects_content_mime_and_path_mismatches() {
    let content = b"the entry must match the signature commitment";
    let envelope = envelope_for(content, "mjksmap-builder-v2-invalid", HashAlgorithmId::Sha256);

    let changed = create_majik_signature_map_entry_v2(
        "docs/report.txt",
        b"different content",
        &envelope,
        Some("text/plain"),
    )
    .unwrap_err();
    assert!(changed.to_string().contains("does not match the hash committed"));

    let invalid_mime =
        create_majik_signature_map_entry_v2("docs/report.txt", content, &envelope, Some("  ")).unwrap_err();
    assert!(invalid_mime.to_string().contains("contentType"));

    let traversal =
        create_majik_signature_map_entry_v2("../outside.txt", content, &envelope, Some("text/plain"))
            .unwrap_err();
    assert!(traversal.to_string().contains("path") || traversal.to_string().contains("Path"));
}

#[test]
fn v2_entry_builder_rejects_envelopes_with_inconsistent_signer_content_hashes() {
    let first_content = b"first signed version";
    let second_content = b"second signed version";
    let first_key = new_key("mjksmap-builder-v2-first-signer");
    let second_key = new_key("mjksmap-builder-v2-second-signer");
    let first_record = MajikSignatureRecordV2::sign(first_content, &first_key, None).unwrap();
    let second_record = MajikSignatureRecordV2::sign(second_content, &second_key, None).unwrap();
    let envelope = MajikSignatureEnvelopeV2::empty()
        .with_signature(&first_record)
        .unwrap()
        .with_signature(&second_record)
        .unwrap();

    let error =
        create_majik_signature_map_entry_v2("docs/multisig.txt", first_content, &envelope, None).unwrap_err();
    assert!(error.to_string().contains("same content hash"));
}

#[test]
fn reader_entry_builder_enforces_expected_length_maximum_and_cancellation() {
    let content = vec![0x5a; 4096];
    let envelope = envelope_for(&content, "mjksmap-builder-v2-limits", HashAlgorithmId::Sha256);

    let mut too_long_reader = io::Cursor::new(content.clone());
    let mut too_long = StreamingHashOptions {
        total_bytes: Some(content.len() as u64 - 1),
        ..StreamingHashOptions::default()
    };
    assert!(create_majik_signature_map_entry_v2_from_reader(
        "docs/large.bin",
        &mut too_long_reader,
        &envelope,
        Some("application/octet-stream"),
        Some(&mut too_long),
    )
    .is_err());

    let mut limited_reader = io::Cursor::new(content.clone());
    let mut limited =
        StreamingHashOptions { max_bytes: Some(content.len() as u64 - 1), ..StreamingHashOptions::default() };
    assert!(create_majik_signature_map_entry_v2_from_reader(
        "docs/large.bin",
        &mut limited_reader,
        &envelope,
        Some("application/octet-stream"),
        Some(&mut limited),
    )
    .is_err());

    let cancelled = AtomicBool::new(true);
    let mut cancelled_reader = io::Cursor::new(content);
    let mut cancelled_options =
        StreamingHashOptions { cancellation: Some(&cancelled), ..StreamingHashOptions::default() };
    assert!(create_majik_signature_map_entry_v2_from_reader(
        "docs/large.bin",
        &mut cancelled_reader,
        &envelope,
        Some("application/octet-stream"),
        Some(&mut cancelled_options),
    )
    .is_err());
}

#[test]
fn reader_builder_propagates_source_errors_and_rejects_short_declared_lengths() {
    let content = b"partial reader bytes";
    let envelope = envelope_for(content, "mjksmap-reader-error", HashAlgorithmId::Sha256);
    let mut failing_reader = ErrorAfterPrefixReader { emitted: false };
    let error = create_majik_signature_map_entry_v2_from_reader(
        "docs/interrupted.bin",
        &mut failing_reader,
        &envelope,
        Some("application/octet-stream"),
        None,
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("simulated interrupted source")
            || error.to_string().to_lowercase().contains("interrupted"),
        "reader failure should be preserved in the returned error: {error}"
    );

    let mut short_reader = io::Cursor::new(content);
    let mut expected_more = StreamingHashOptions {
        total_bytes: Some(content.len() as u64 + 1),
        ..StreamingHashOptions::default()
    };
    let short = create_majik_signature_map_entry_v2_from_reader(
        "docs/short.bin",
        &mut short_reader,
        &envelope,
        Some("application/octet-stream"),
        Some(&mut expected_more),
    );
    assert!(short.is_err(), "reader EOF before declared total length must fail closed");
}
