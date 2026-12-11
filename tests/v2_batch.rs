//! V2 detached batch orchestration and boundary tests.

mod common;

use std::io::{self, Cursor, Read};
use std::sync::atomic::{AtomicBool, Ordering};

use common::new_key;
use majik_signature::{
    BatchFileInputV2, BatchSignModeV2, BatchSignOptionsV2, BatchSignResultV2, BatchStreamingOptionsV2,
    BatchStreamingVerifyOptionsV2, BatchVerifyInputV2, BatchVerifyOptionsV2, BatchVerifySummaryV2,
    EnvelopeAlgorithmRuleV2, EnvelopeInputV2, EnvelopePolicyOptionsV2, EnvelopeSignerRuleV2,
    FileVerifyStatusV2, HashAlgorithmId, MajikHashJSON, MajikSignature, MajikSignatureMapV2,
    MajikSignatureV2, MjksMapEntryV2, MjksMapV2Input, SignFileV2Options, StreamingBatchFileInputV2,
    StreamingBatchVerifyInputV2, VerifyFileV2Options,
};

#[derive(Default)]
struct FailingReader {
    emitted_prefix: bool,
}

impl Read for FailingReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if !self.emitted_prefix {
            let prefix = b"partial data before reader failure";
            let count = prefix.len().min(output.len());
            output[..count].copy_from_slice(&prefix[..count]);
            self.emitted_prefix = true;
            return Ok(count);
        }
        Err(io::Error::other("synthetic reader failure"))
    }
}

struct CountingReader {
    inner: Cursor<Vec<u8>>,
    reads: usize,
}

impl CountingReader {
    fn new(bytes: &[u8]) -> Self {
        Self { inner: Cursor::new(bytes.to_vec()), reads: 0 }
    }

    fn position(&self) -> u64 {
        self.inner.position()
    }

    fn reads(&self) -> usize {
        self.reads
    }
}

impl Read for CountingReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        self.inner.read(output)
    }
}

fn default_verify_options(key: &majik_key::MajikKey) -> BatchVerifyOptionsV2 {
    BatchVerifyOptionsV2 {
        expected_signers: Some(vec![MajikSignature::expected_signer_from_key(key).unwrap()]),
        allow_embedded_signers: false,
        ..BatchVerifyOptionsV2::default()
    }
}

#[test]
fn buffered_v2_batch_signs_a_manifest_and_verifies_every_file() {
    let key = new_key("v2-batch-buffered");
    let files = vec![
        BatchFileInputV2 {
            path: "docs/one.txt".into(),
            blob: b"first V2 batch file".to_vec(),
            mime_type: Some("text/plain".into()),
        },
        BatchFileInputV2 {
            path: "assets/two.bin".into(),
            blob: vec![1, 2, 3, 4, 5],
            mime_type: Some("application/octet-stream".into()),
        },
    ];
    let options = BatchSignOptionsV2 {
        hash_algorithm: Some(HashAlgorithmId::Sha3_512),
        ..BatchSignOptionsV2::default()
    };
    let signed = MajikSignature::sign_batch_detached(&files, &key, Some(&options)).unwrap();
    let BatchSignResultV2::Map { map, map_blob, failures } = signed else {
        panic!("expected MJKSMAP output");
    };

    assert!(failures.is_empty());
    assert_eq!(map.version(), 2);
    assert_eq!(map.size(), 2);
    assert!(map_blob.starts_with(b"MJKSMAP"));
    assert_eq!(map.entries()[0].content_hash.alg, HashAlgorithmId::Sha3_512.as_str());
    assert_eq!(map.entries()[0].envelope.version, 2);
    assert_eq!(map.entries()[0].envelope.signatures[0].payload_version, 2);

    let parsed = MajikSignatureMapV2::from_mjksmap(&map_blob).unwrap();
    assert_eq!(parsed.hash(), map.hash());
    let verify_files = files
        .iter()
        .map(|file| BatchVerifyInputV2 {
            path: file.path.clone(),
            blob: file.blob.clone(),
            mime_type: file.mime_type.clone(),
        })
        .collect::<Vec<_>>();
    let verified = MajikSignature::verify_files_from_mjksmap(
        &parsed,
        &verify_files,
        Some(&default_verify_options(&key)),
    )
    .unwrap();
    assert_eq!(
        verified.iter().map(|entry| entry.status).collect::<Vec<_>>(),
        vec![FileVerifyStatusV2::Verified, FileVerifyStatusV2::Verified,]
    );
    assert_eq!(
        MajikSignature::summarize_batch_verification(&verified),
        BatchVerifySummaryV2 {
            total: 2,
            verified: 2,
            invalid: 0,
            tampered: 0,
            not_in_map: 0,
            all_valid: true,
        }
    );
}

#[test]
fn separate_v2_batch_outputs_are_valid_detached_mjksig_sidecars() {
    let key = new_key("v2-batch-separate");
    let file = b"detached V2 sidecar content";
    let signed = MajikSignature::sign_batch_detached(
        &[BatchFileInputV2 {
            path: "separate.txt".into(),
            blob: file.to_vec(),
            mime_type: Some("text/plain".into()),
        }],
        &key,
        Some(&BatchSignOptionsV2 { mode: Some(BatchSignModeV2::Separate), ..Default::default() }),
    )
    .unwrap();
    let BatchSignResultV2::Separate { signatures, failures } = signed else {
        panic!("expected separate MJKSIG output");
    };
    assert!(failures.is_empty());
    assert_eq!(signatures.len(), 1);
    assert_eq!(signatures[0].path, "separate.txt");

    let verified = MajikSignature::verify_file_detached(
        file,
        &EnvelopeInputV2::Mjksig(signatures[0].blob.clone()),
        Some(&VerifyFileV2Options {
            expected_signers: Some(vec![MajikSignature::expected_signer_from_key(&key).unwrap()]),
            ..VerifyFileV2Options::default()
        }),
    )
    .unwrap();
    assert!(verified.valid);
}

#[test]
fn public_root_facade_exposes_detached_and_buffered_streaming_batch_workflows() {
    let key = new_key("v2-batch-root-facade");
    let bytes = b"package root detached signing";
    let detached = MajikSignature::sign_file_detached(bytes, &key, None).unwrap();
    assert!(detached.mjksig.starts_with(b"MJKSIG"));
    let detached_verification = MajikSignature::verify_file_detached(
        &detached.blob,
        &EnvelopeInputV2::Mjksig(detached.mjksig),
        Some(&VerifyFileV2Options {
            expected_signers: Some(vec![MajikSignature::expected_signer_from_key(&key).unwrap()]),
            ..VerifyFileV2Options::default()
        }),
    )
    .unwrap();
    assert!(detached_verification.valid);

    let files = vec![BatchFileInputV2 {
        path: "root/buffered.txt".into(),
        blob: b"root facade buffered batch".to_vec(),
        mime_type: Some("text/plain".into()),
    }];
    let signed = MajikSignature::sign_batch_detached(&files, &key, None).unwrap();
    let BatchSignResultV2::Map { map, .. } = signed else {
        panic!("expected map mode");
    };
    let verified = MajikSignature::verify_files_from_mjksmap(
        &map,
        &[BatchVerifyInputV2 {
            path: files[0].path.clone(),
            blob: files[0].blob.clone(),
            mime_type: files[0].mime_type.clone(),
        }],
        Some(&default_verify_options(&key)),
    )
    .unwrap();
    assert_eq!(verified[0].status, FileVerifyStatusV2::Verified);

    let v2_handler = MajikSignatureV2;
    let handler_signed = v2_handler.sign_batch_detached(&files, &key, None).unwrap();
    assert!(matches!(handler_signed, BatchSignResultV2::Map { .. }));

    let stream_bytes = b"root facade streaming batch";
    let mut reader = Cursor::new(stream_bytes.to_vec());
    let mut stream_files = [StreamingBatchFileInputV2 {
        path: "root/streamed.txt".into(),
        reader: &mut reader,
        total_bytes: Some(stream_bytes.len() as u64),
        mime_type: Some("text/plain".into()),
    }];
    let mut stream_options = BatchStreamingOptionsV2::default();
    let streamed =
        MajikSignature::sign_batch_detached_stream(&mut stream_files, &key, None, &mut stream_options)
            .unwrap();
    let BatchSignResultV2::Map { map, .. } = streamed else {
        panic!("expected streaming map mode");
    };
    let mut verify_reader = Cursor::new(stream_bytes.to_vec());
    let mut verify_files = [StreamingBatchVerifyInputV2 {
        path: "root/streamed.txt".into(),
        reader: &mut verify_reader,
        total_bytes: Some(stream_bytes.len() as u64),
    }];
    let mut verify_streaming = BatchStreamingOptionsV2::default();
    let streamed_verify = MajikSignature::verify_files_from_mjksmap_stream(
        &map,
        &mut verify_files,
        Some(&BatchStreamingVerifyOptionsV2 {
            expected_signers: Some(vec![MajikSignature::expected_signer_from_key(&key).unwrap()]),
            ..Default::default()
        }),
        &mut verify_streaming,
    )
    .unwrap();
    assert_eq!(streamed_verify[0].status, FileVerifyStatusV2::Verified);
}

#[test]
fn path_first_tamper_detection_and_content_hash_relocation_are_preserved() {
    let key = new_key("v2-batch-relocation");
    let original = b"unchanged bytes after relocation";
    let signed = MajikSignature::sign_batch_detached(
        &[BatchFileInputV2 {
            path: "original/name.txt".into(),
            blob: original.to_vec(),
            ..Default::default()
        }],
        &key,
        None,
    )
    .unwrap();
    let BatchSignResultV2::Map { map, .. } = signed else { panic!("expected map") };

    let relocated = MajikSignature::verify_files_from_mjksmap(
        &map,
        &[BatchVerifyInputV2 {
            path: "moved/renamed.txt".into(),
            blob: original.to_vec(),
            ..Default::default()
        }],
        Some(&BatchVerifyOptionsV2 { require_all_present: true, ..default_verify_options(&key) }),
    )
    .unwrap();
    assert_eq!(relocated[0].status, FileVerifyStatusV2::Verified);
    assert_eq!(relocated[0].relocated_from.as_deref(), Some("original/name.txt"));

    let tampered = MajikSignature::verify_files_from_mjksmap(
        &map,
        &[BatchVerifyInputV2 {
            path: "original/name.txt".into(),
            blob: b"changed content".to_vec(),
            ..Default::default()
        }],
        Some(&default_verify_options(&key)),
    )
    .unwrap();
    assert_eq!(tampered[0].status, FileVerifyStatusV2::Tampered);

    let missing = MajikSignature::verify_files_from_mjksmap(
        &map,
        &[BatchVerifyInputV2 {
            path: "missing.txt".into(),
            blob: b"content absent from manifest".to_vec(),
            ..Default::default()
        }],
        Some(&BatchVerifyOptionsV2 { require_all_present: true, ..Default::default() }),
    );
    assert!(missing.unwrap_err().to_string().contains("not found"));
}

#[test]
fn mixed_signer_hash_algorithms_are_verified_in_one_reader_pass() {
    let first_key = new_key("v2-batch-mixed-hash-first");
    let second_key = new_key("v2-batch-mixed-hash-second");
    let content = b"one logical file with signers using different digest algorithms";
    let first_options = SignFileV2Options {
        hash_algorithm: Some(HashAlgorithmId::Sha256),
        content_type: Some("text/plain".into()),
        policy: Some(EnvelopePolicyOptionsV2 {
            signers: EnvelopeSignerRuleV2::Open,
            algorithms: EnvelopeAlgorithmRuleV2::Open,
        }),
        ..SignFileV2Options::default()
    };
    let first = MajikSignature::sign_file_detached(content, &first_key, Some(&first_options)).unwrap();
    let second_options = SignFileV2Options {
        existing_envelope: Some(EnvelopeInputV2::Json(Box::new(first.envelope.clone()))),
        algorithms: Some(vec!["pq:ml-dsa-87".into()]),
        hash_algorithm: Some(HashAlgorithmId::Sha3_512),
        content_type: Some("text/plain".into()),
        ..SignFileV2Options::default()
    };
    let second = MajikSignature::sign_file_detached(&first.blob, &second_key, Some(&second_options)).unwrap();

    let map = MajikSignatureMapV2::empty(None)
        .unwrap()
        .with_entry(MjksMapEntryV2 {
            path: "mixed/signer.txt".into(),
            content_hash: first.signature.content_hash().unwrap().to_json(),
            size: Some(content.len() as u64),
            mime_type: Some("text/plain".into()),
            envelope: second.envelope,
        })
        .unwrap();

    let expected = vec![
        MajikSignature::expected_signer_from_key(&first_key).unwrap(),
        MajikSignature::expected_signer_from_key_with_algorithms(&second_key, &["pq:ml-dsa-87".to_string()])
            .unwrap(),
    ];
    let mut reader = CountingReader::new(content);
    let mut files = [StreamingBatchVerifyInputV2 {
        path: "mixed/signer.txt".into(),
        reader: &mut reader,
        total_bytes: Some(content.len() as u64),
    }];
    let mut streaming = BatchStreamingOptionsV2::default();
    let result = MajikSignature::verify_files_from_mjksmap_stream(
        &map,
        &mut files,
        Some(&BatchStreamingVerifyOptionsV2 {
            expected_signers: Some(expected),
            allow_embedded_signers: false,
            ..Default::default()
        }),
        &mut streaming,
    )
    .unwrap();
    assert_eq!(result[0].status, FileVerifyStatusV2::Verified);
    assert_eq!(result[0].verification.as_ref().unwrap().results.len(), 2);
    assert_eq!(reader.position(), content.len() as u64);
    assert!(reader.reads() > 0);
}

#[test]
fn empty_manifest_is_not_in_map_and_does_not_consume_reader_inputs() {
    let map = MajikSignatureMapV2::empty(None).unwrap();
    let file = b"orphan without a map entry";
    let buffered = MajikSignature::verify_files_from_mjksmap(
        &map,
        &[BatchVerifyInputV2 { path: "orphan.txt".into(), blob: file.to_vec(), ..Default::default() }],
        None,
    )
    .unwrap();
    assert_eq!(buffered[0].status, FileVerifyStatusV2::NotInMap);

    let mut reader = Cursor::new(file.to_vec());
    let mut files = [StreamingBatchVerifyInputV2 {
        path: "orphan.txt".into(),
        reader: &mut reader,
        total_bytes: Some(file.len() as u64),
    }];
    let mut streaming = BatchStreamingOptionsV2::default();
    let result =
        MajikSignature::verify_files_from_mjksmap_stream(&map, &mut files, None, &mut streaming).unwrap();
    assert_eq!(result[0].status, FileVerifyStatusV2::NotInMap);
    assert_eq!(reader.position(), 0, "an empty manifest must not consume a source");

    let mut require_all_reader = Cursor::new(file.to_vec());
    let mut require_all_files = [StreamingBatchVerifyInputV2 {
        path: "orphan.txt".into(),
        reader: &mut require_all_reader,
        total_bytes: Some(file.len() as u64),
    }];
    let error = MajikSignature::verify_files_from_mjksmap_stream(
        &map,
        &mut require_all_files,
        Some(&BatchStreamingVerifyOptionsV2 { require_all_present: true, ..Default::default() }),
        &mut streaming,
    )
    .unwrap_err();
    assert!(error.to_string().contains("not found"));
    assert_eq!(require_all_reader.position(), 0);
}

#[test]
fn empty_batches_and_normalized_duplicate_paths_are_rejected_before_io() {
    let key = new_key("v2-batch-input-validation");
    assert!(MajikSignature::sign_batch_detached(&[], &key, None).is_err());

    let duplicates = vec![
        BatchFileInputV2 { path: "docs/shared.txt".into(), blob: b"one".to_vec(), ..Default::default() },
        BatchFileInputV2 { path: "docs\\shared.txt".into(), blob: b"two".to_vec(), ..Default::default() },
    ];
    let error = MajikSignature::sign_batch_detached(&duplicates, &key, None).unwrap_err();
    assert!(error.to_string().contains("Duplicate normalized path"));

    let mut first = Cursor::new(b"one".to_vec());
    let mut second = Cursor::new(b"two".to_vec());
    let mut duplicate_streams = [
        StreamingBatchFileInputV2 {
            path: "docs/shared.txt".into(),
            reader: &mut first,
            total_bytes: None,
            mime_type: None,
        },
        StreamingBatchFileInputV2 {
            path: "docs\\shared.txt".into(),
            reader: &mut second,
            total_bytes: None,
            mime_type: None,
        },
    ];
    let mut streaming = BatchStreamingOptionsV2::default();
    assert!(MajikSignature::sign_batch_detached_stream(&mut duplicate_streams, &key, None, &mut streaming)
        .is_err());
    assert_eq!(first.position(), 0);
    assert_eq!(second.position(), 0);

    let signed = MajikSignature::sign_batch_detached(
        &[BatchFileInputV2 {
            path: "docs/shared.txt".into(),
            blob: b"content".to_vec(),
            ..Default::default()
        }],
        &key,
        None,
    )
    .unwrap();
    let BatchSignResultV2::Map { map, .. } = signed else { panic!("expected map") };
    let duplicate_verify = [
        BatchVerifyInputV2 {
            path: "docs/shared.txt".into(),
            blob: b"content".to_vec(),
            ..Default::default()
        },
        BatchVerifyInputV2 {
            path: "docs\\shared.txt".into(),
            blob: b"content".to_vec(),
            ..Default::default()
        },
    ];
    assert!(MajikSignature::verify_files_from_mjksmap(&map, &duplicate_verify, None).is_err());
}

#[test]
fn malformed_v2_manifests_reject_unsafe_paths_versions_and_bad_root_hashes() {
    let key = new_key("v2-batch-malformed-map");
    let signed = MajikSignature::sign_batch_detached(
        &[BatchFileInputV2 {
            path: "safe/file.txt".into(),
            blob: b"map validation".to_vec(),
            ..Default::default()
        }],
        &key,
        None,
    )
    .unwrap();
    let BatchSignResultV2::Map { map, .. } = signed else { panic!("expected map") };
    let json = map.to_json();

    let mut unsafe_entries = json.entries.clone();
    unsafe_entries[0].path = "../outside-root.txt".into();
    assert!(MajikSignatureMapV2::from_json(MjksMapV2Input {
        version: 2,
        created_at: json.created_at.clone(),
        entries: unsafe_entries,
        hash: None,
    })
    .is_err());

    assert!(MajikSignatureMapV2::from_json(MjksMapV2Input {
        version: 99,
        created_at: json.created_at.clone(),
        entries: json.entries.clone(),
        hash: None,
    })
    .is_err());

    assert!(MajikSignatureMapV2::from_json(MjksMapV2Input {
        version: 2,
        created_at: json.created_at,
        entries: json.entries,
        hash: Some(MajikHashJSON { alg: "hash:sha3-512".into(), hash: "0".repeat(128) }),
    })
    .unwrap_err()
    .to_string()
    .contains("root hash"));
}

#[test]
fn pre_cancelled_streaming_signing_does_not_read_the_source() {
    let key = new_key("v2-batch-cancelled-before-read");
    let cancelled = AtomicBool::new(true);
    let mut reader = Cursor::new(b"must not be read".to_vec());
    let mut files = [StreamingBatchFileInputV2 {
        path: "cancelled.txt".into(),
        reader: &mut reader,
        total_bytes: None,
        mime_type: None,
    }];
    let mut streaming = BatchStreamingOptionsV2 { cancellation: Some(&cancelled), ..Default::default() };
    assert!(MajikSignature::sign_batch_detached_stream(&mut files, &key, None, &mut streaming).is_err());
    assert_eq!(reader.position(), 0);
}

#[test]
fn cancellation_between_batch_files_stops_before_the_next_source() {
    let key = new_key("v2-batch-cancel-between-files");
    let cancelled = AtomicBool::new(false);
    let mut first = Cursor::new(b"first file triggers cancellation".to_vec());
    let mut second = Cursor::new(b"second file must not be read".to_vec());
    let mut files = [
        StreamingBatchFileInputV2 {
            path: "first.txt".into(),
            reader: &mut first,
            total_bytes: None,
            mime_type: None,
        },
        StreamingBatchFileInputV2 {
            path: "second.txt".into(),
            reader: &mut second,
            total_bytes: None,
            mime_type: None,
        },
    ];
    let mut progress = |event: majik_signature::BatchStreamingProgressV2| {
        if event.index == 0 {
            cancelled.store(true, Ordering::Release);
        }
    };
    let mut streaming = BatchStreamingOptionsV2 {
        cancellation: Some(&cancelled),
        on_progress: Some(&mut progress),
        ..Default::default()
    };
    assert!(MajikSignature::sign_batch_detached_stream(
        &mut files,
        &key,
        Some(&BatchSignOptionsV2 { continue_on_error: true, ..Default::default() }),
        &mut streaming,
    )
    .is_err());
    assert_eq!(second.position(), 0);
}

#[test]
fn streaming_byte_limits_apply_to_signing_and_verification_including_unknown_lengths() {
    let key = new_key("v2-batch-max-bytes");
    let bytes = b"bounded input source";
    let signed = MajikSignature::sign_batch_detached(
        &[BatchFileInputV2 { path: "bounded.txt".into(), blob: bytes.to_vec(), ..Default::default() }],
        &key,
        None,
    )
    .unwrap();
    let BatchSignResultV2::Map { map, .. } = signed else { panic!("expected map") };

    let mut sign_reader = Cursor::new(bytes.to_vec());
    let mut sign_files = [StreamingBatchFileInputV2 {
        path: "too-large.txt".into(),
        reader: &mut sign_reader,
        total_bytes: Some(bytes.len() as u64),
        mime_type: None,
    }];
    let mut too_small =
        BatchStreamingOptionsV2 { max_bytes_per_file: Some(bytes.len() as u64 - 1), ..Default::default() };
    assert!(MajikSignature::sign_batch_detached_stream(&mut sign_files, &key, None, &mut too_small).is_err());

    let mut verify_reader = Cursor::new(bytes.to_vec());
    let mut verify_files = [StreamingBatchVerifyInputV2 {
        path: "bounded.txt".into(),
        reader: &mut verify_reader,
        total_bytes: Some(bytes.len() as u64),
    }];
    let verify_error = MajikSignature::verify_files_from_mjksmap_stream(
        &map,
        &mut verify_files,
        Some(&BatchStreamingVerifyOptionsV2 {
            expected_signers: Some(vec![MajikSignature::expected_signer_from_key(&key).unwrap()]),
            ..Default::default()
        }),
        &mut too_small,
    );
    assert!(verify_error.is_err());

    let mut unknown_reader = Cursor::new(bytes.to_vec());
    let mut unknown_files = [StreamingBatchFileInputV2 {
        path: "unknown-length.txt".into(),
        reader: &mut unknown_reader,
        total_bytes: None,
        mime_type: None,
    }];
    assert!(
        MajikSignature::sign_batch_detached_stream(&mut unknown_files, &key, None, &mut too_small,).is_err()
    );
}

#[test]
fn streaming_continue_on_error_collects_failures_and_signs_later_files() {
    let key = new_key("v2-batch-continue-on-error");
    let mut first = Cursor::new(b"first successful stream".to_vec());
    let mut failed = FailingReader::default();
    let mut last = Cursor::new(b"last successful stream".to_vec());
    let mut files = [
        StreamingBatchFileInputV2 {
            path: "first.txt".into(),
            reader: &mut first,
            total_bytes: None,
            mime_type: None,
        },
        StreamingBatchFileInputV2 {
            path: "failed.txt".into(),
            reader: &mut failed,
            total_bytes: None,
            mime_type: None,
        },
        StreamingBatchFileInputV2 {
            path: "last.txt".into(),
            reader: &mut last,
            total_bytes: None,
            mime_type: None,
        },
    ];
    let mut streaming = BatchStreamingOptionsV2::default();
    let signed = MajikSignature::sign_batch_detached_stream(
        &mut files,
        &key,
        Some(&BatchSignOptionsV2 {
            continue_on_error: true,
            ..Default::default()
        }),
        &mut streaming,
    )
    .unwrap();

    let BatchSignResultV2::Map { map, failures, .. } = signed else {
        panic!("expected map mode");
    };
    assert_eq!(map.size(), 2);
    assert_eq!(map.get_by_path("first.txt").unwrap().unwrap().path, "first.txt");
    assert_eq!(map.get_by_path("last.txt").unwrap().unwrap().path, "last.txt");
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].path, "failed.txt");
}

#[test]
fn corrupted_detached_mjksig_sidecars_are_rejected() {
    let key = new_key("v2-batch-corrupt-sidecar");
    let file = b"sidecar integrity";
    let signed = MajikSignature::sign_batch_detached(
        &[BatchFileInputV2 { path: "sidecar.txt".into(), blob: file.to_vec(), ..Default::default() }],
        &key,
        Some(&BatchSignOptionsV2 { mode: Some(BatchSignModeV2::Separate), ..Default::default() }),
    )
    .unwrap();
    let BatchSignResultV2::Separate { signatures, .. } = signed else { panic!("expected separate") };
    let mut corrupted = signatures[0].blob.clone();
    corrupted[0] ^= 0xff;
    let error = MajikSignature::verify_file_detached(
        file,
        &EnvelopeInputV2::Mjksig(corrupted),
        Some(&VerifyFileV2Options {
            expected_signers: Some(vec![MajikSignature::expected_signer_from_key(&key).unwrap()]),
            ..VerifyFileV2Options::default()
        }),
    )
    .unwrap_err();
    assert!(error.to_string().to_lowercase().contains("mjksig"));
}
