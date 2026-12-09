//! Rust-specific adversarial and concurrency regression tests.
use majik_signature::{decode_cbor, HashAlgorithmId, MajikHash, SignatureHandlerRegistry};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::thread;

#[test]
fn bounded_random_cbor_corpus_never_panics() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for case in 0..1024usize {
        let len = case % 513;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).unwrap();
        for _ in 0..len {
            // Deterministic xorshift corpus: reproducible without a random dependency.
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            bytes.push(state as u8);
        }
        let parsed = catch_unwind(AssertUnwindSafe(|| decode_cbor(&bytes)));
        assert!(parsed.is_ok(), "CBOR parser panicked for corpus item {case}");
    }
}

#[test]
fn immutable_crypto_registries_and_hashing_are_safe_under_parallel_reads() {
    let workers = (0..8).map(|_| {
        thread::spawn(|| {
            for _ in 0..128 {
                let ids = vec!["classic:ed25519".to_string(), "pq:ml-dsa-87".to_string()];
                let resolved = SignatureHandlerRegistry::resolve(&ids).unwrap();
                assert_eq!(resolved.len(), 2);

                let hash = MajikHash::digest(b"parallel immutable registry test", HashAlgorithmId::Sha256);
                assert_eq!(
                    hash.to_hex(),
                    "4020a095c9c25f8a063c69cf7c67b49eb4baa6cc96236ec4a0e5dd154c53283a"
                );
            }
        })
    });
    for worker in workers {
        worker.join().expect("concurrent registry/hash worker must not panic");
    }
}
