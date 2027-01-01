//! Cross-version streaming signature behavior and bounded-reader guarantees.

mod common;

use std::io::{self, Read};
use std::sync::atomic::AtomicBool;

use common::new_key;
use jiff::Timestamp;
use majik_signature::core::hash::streaming::StreamingHashOptions;
use majik_signature::core::hash::HashAlgorithmId;
use majik_signature::protocol::protocol_handler::{ProtocolSignStreamInput, ProtocolVerifyStreamInput};
use majik_signature::protocol::v1::signature::MajikSignature as MajikSignatureV1Record;
use majik_signature::protocol::v2::handler::MajikSignatureV2;
use majik_signature::protocol::v2::signature::MajikSignatureRecordV2;
use majik_signature::protocol::v2::types::{ExpectedSignerV2, SignOptionsV2};
use majik_signature::{
    ExpectedSignerInput, MajikSignatureRecordInput, MajikSignatureV2Facade as MajikSignature,
    VerificationOutput, DEFAULT_SIGNATURE_ALGORITHMS,
};

struct FragmentedReader<'a> {
    bytes: &'a [u8],
    offset: usize,
    fragment_sizes: &'a [usize],
    next_fragment: usize,
}

impl<'a> FragmentedReader<'a> {
    fn new(bytes: &'a [u8], fragment_sizes: &'a [usize]) -> Self {
        Self { bytes, offset: 0, fragment_sizes, next_fragment: 0 }
    }
}

impl Read for FragmentedReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.offset >= self.bytes.len() {
            return Ok(0);
        }
        let requested = self.fragment_sizes[self.next_fragment % self.fragment_sizes.len()];
        self.next_fragment += 1;
        let count = requested.min(output.len()).min(self.bytes.len() - self.offset);
        output[..count].copy_from_slice(&self.bytes[self.offset..self.offset + count]);
        self.offset += count;
        Ok(count)
    }
}

fn expected_signer(key: &majik_key::MajikKey) -> ExpectedSignerV2 {
    ExpectedSignerV2::from_majik_key(key, &DEFAULT_SIGNATURE_ALGORITHMS.map(str::to_string)).unwrap()
}

fn deterministic_options(hash_algorithm: HashAlgorithmId) -> SignOptionsV2 {
    SignOptionsV2 {
        hash_algorithm: Some(hash_algorithm),
        timestamp: Some("2026-12-10T00:00:00.000Z".into()),
        ..SignOptionsV2::default()
    }
}

#[test]
fn v2_reader_signing_matches_buffered_signing_for_every_hash_algorithm() {
    let key = new_key("v2-stream-sign-all-hashes");
    let content = b"V2 streaming signatures must use the selected canonical hash algorithm";
    let algorithms = [
        HashAlgorithmId::Sha256,
        HashAlgorithmId::Sha384,
        HashAlgorithmId::Sha512,
        HashAlgorithmId::Sha3_256,
        HashAlgorithmId::Sha3_512,
    ];

    for algorithm in algorithms {
        let options = deterministic_options(algorithm);
        let buffered = MajikSignatureRecordV2::sign(content, &key, Some(&options)).unwrap();

        let mut reader = FragmentedReader::new(content, &[1, 7, 2, 31, 3, 64]);
        let mut streaming = StreamingHashOptions {
            chunk_size: 64 * 1024,
            total_bytes: Some(content.len() as u64),
            ..StreamingHashOptions::default()
        };
        let streamed = MajikSignatureRecordV2::sign_reader_with_options(
            &mut reader,
            &key,
            Some(&options),
            &mut streaming,
        )
        .unwrap();

        // ML-DSA signing is randomized, so equivalent records do not
        // necessarily contain byte-identical signature values. Compare every
        // deterministic record field and verify each signature independently.
        let mut buffered_record = buffered.to_json();
        let mut streamed_record = streamed.to_json();
        let buffered_signatures = std::mem::take(&mut buffered_record.signatures);
        let streamed_signatures = std::mem::take(&mut streamed_record.signatures);

        assert_eq!(
            streamed_record,
            buffered_record,
            "streamed record metadata/content commitment differs for {}",
            algorithm.as_str()
        );
        assert_eq!(
            streamed_signatures.iter().map(|entry| entry.alg.as_str()).collect::<Vec<_>>(),
            buffered_signatures.iter().map(|entry| entry.alg.as_str()).collect::<Vec<_>>(),
            "streamed signature algorithm set differs for {}",
            algorithm.as_str()
        );

        let trusted = expected_signer(&key);

        let mut buffered_verify_reader = FragmentedReader::new(content, &[4, 1, 12, 3]);
        let mut buffered_verify_options = StreamingHashOptions {
            total_bytes: Some(content.len() as u64),
            ..StreamingHashOptions::default()
        };
        let buffered_verification = buffered
            .verify_reader_with_options(
                &mut buffered_verify_reader,
                &trusted,
                None,
                &mut buffered_verify_options,
            )
            .unwrap();
        assert!(
            buffered_verification.valid,
            "buffered signature failed verification for {}: {:?}",
            algorithm.as_str(),
            buffered_verification.reason
        );

        let mut streamed_verify_reader = FragmentedReader::new(content, &[2, 9, 1, 17]);
        let mut streamed_verify_options = StreamingHashOptions {
            total_bytes: Some(content.len() as u64),
            ..StreamingHashOptions::default()
        };
        let streamed_verification = streamed
            .verify_reader_with_options(
                &mut streamed_verify_reader,
                &trusted,
                None,
                &mut streamed_verify_options,
            )
            .unwrap();
        assert!(
            streamed_verification.valid,
            "streamed signature failed verification for {}: {:?}",
            algorithm.as_str(),
            streamed_verification.reason
        );
    }
}

#[test]
fn v2_reader_verification_uses_the_record_hash_and_rejects_changed_content() {
    let key = new_key("v2-stream-verify");
    let content = b"verify V2 data incrementally using its declared hash algorithm";
    let options = deterministic_options(HashAlgorithmId::Sha3_512);
    let record = MajikSignatureRecordV2::sign(content, &key, Some(&options)).unwrap();
    let trusted = expected_signer(&key);

    let mut reader = FragmentedReader::new(content, &[3, 1, 19, 2, 7]);
    let mut streaming =
        StreamingHashOptions { total_bytes: Some(content.len() as u64), ..StreamingHashOptions::default() };
    let valid = record.verify_reader_with_options(&mut reader, &trusted, None, &mut streaming).unwrap();
    assert!(valid.valid, "{:?}", valid.reason);

    let changed = b"verify V2 data incrementally using a changed payload";
    let mut tampered_reader = FragmentedReader::new(changed, &[5, 2, 1, 13]);
    let mut tampered_streaming = StreamingHashOptions::default();
    let rejected = record
        .verify_reader_with_options(&mut tampered_reader, &trusted, None, &mut tampered_streaming)
        .unwrap();
    assert!(!rejected.valid);
    assert_eq!(rejected.reason.as_deref(), Some("Streamed content hash does not match"));
}

#[test]
fn v2_reader_signing_enforces_declared_length_maximum_and_cancellation() {
    let key = new_key("v2-stream-limits");
    let content = vec![0x5a; 1024];
    let options = deterministic_options(HashAlgorithmId::Sha256);

    let mut overlong_reader = io::Cursor::new(content.clone());
    let mut overlong = StreamingHashOptions {
        total_bytes: Some(content.len() as u64 - 1),
        ..StreamingHashOptions::default()
    };
    assert!(MajikSignatureRecordV2::sign_reader_with_options(
        &mut overlong_reader,
        &key,
        Some(&options),
        &mut overlong,
    )
    .is_err());

    let mut limited_reader = io::Cursor::new(content.clone());
    let mut limited =
        StreamingHashOptions { max_bytes: Some(content.len() as u64 - 1), ..StreamingHashOptions::default() };
    assert!(MajikSignatureRecordV2::sign_reader_with_options(
        &mut limited_reader,
        &key,
        Some(&options),
        &mut limited,
    )
    .is_err());

    let cancelled = AtomicBool::new(true);
    let mut cancelled_reader = io::Cursor::new(content);
    let mut cancelled_options =
        StreamingHashOptions { cancellation: Some(&cancelled), ..StreamingHashOptions::default() };
    assert!(MajikSignatureRecordV2::sign_reader_with_options(
        &mut cancelled_reader,
        &key,
        Some(&options),
        &mut cancelled_options,
    )
    .is_err());
}

#[test]
fn v2_protocol_handler_exposes_stream_sign_and_verify() {
    let key = new_key("v2-stream-protocol-handler");
    let content = b"stream operation through versioned ProtocolHandler trait";
    let options = deterministic_options(HashAlgorithmId::Sha384);
    let handler = MajikSignatureV2;

    let mut sign_reader = FragmentedReader::new(content, &[2, 1, 9, 4]);
    let mut sign_streaming = StreamingHashOptions::default();
    let record = majik_signature::ProtocolHandler::sign_stream(
        &handler,
        ProtocolSignStreamInput {
            reader: &mut sign_reader,
            key: &key,
            options: Some(&options),
            streaming: &mut sign_streaming,
        },
    )
    .unwrap();

    let trusted = expected_signer(&key);
    let mut verify_reader = FragmentedReader::new(content, &[1, 3, 5, 8]);
    let mut verify_streaming = StreamingHashOptions::default();
    let verified = majik_signature::ProtocolHandler::verify_stream(
        &handler,
        ProtocolVerifyStreamInput {
            reader: &mut verify_reader,
            signature: &record,
            signer: &trusted,
            now: None,
            streaming: &mut verify_streaming,
        },
    )
    .unwrap();
    assert!(verified.valid, "{:?}", verified.reason);
}

#[test]
fn version_aware_facade_verifies_v1_and_v2_records_from_readers() {
    let key = new_key("streaming-versioned-facade");
    let content = b"version-aware root facade reader verification";

    let v1 = MajikSignatureV1Record::sign(content, &key, None).unwrap();
    let v1_keys = MajikSignatureV1Record::public_keys_from_majik_key(&key).unwrap();
    let mut v1_reader = FragmentedReader::new(content, &[3, 1, 6]);
    let mut v1_streaming = StreamingHashOptions::default();
    let v1_result = MajikSignature::verify_stream(
        &mut v1_reader,
        &MajikSignatureRecordInput::V1(v1),
        &ExpectedSignerInput::V1(v1_keys),
        Some(Timestamp::now()),
        &mut v1_streaming,
    )
    .unwrap();
    assert!(matches!(v1_result, VerificationOutput::V1(result) if result.valid));

    let v2_options = deterministic_options(HashAlgorithmId::Sha256);
    let mut v2_sign_reader = FragmentedReader::new(content, &[2, 7, 1]);
    let mut v2_sign_streaming = StreamingHashOptions::default();
    let v2 =
        MajikSignature::sign_stream(&mut v2_sign_reader, &key, Some(&v2_options), &mut v2_sign_streaming)
            .unwrap();
    let v2_keys = expected_signer(&key);
    let mut v2_verify_reader = FragmentedReader::new(content, &[1, 1, 5, 3]);
    let mut v2_verify_streaming = StreamingHashOptions::default();
    let v2_result = MajikSignature::verify_stream(
        &mut v2_verify_reader,
        &MajikSignatureRecordInput::V2(v2),
        &ExpectedSignerInput::V2(v2_keys),
        Some(Timestamp::now()),
        &mut v2_verify_streaming,
    )
    .unwrap();
    assert!(matches!(v2_result, VerificationOutput::V2(result) if result.valid));
}
