//! Uniform one-shot and incremental hashing adapters, matching core/hash/handler.ts.

use sha2::{Digest, Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_512};

use crate::core::hash::registry::{HashAlgorithmId, HashAlgorithmInfo, HASH_ALGORITHMS};

pub trait IncrementalHasher {
    fn update(&mut self, bytes: &[u8]);
    fn digest(self: Box<Self>) -> Vec<u8>;
}

enum HashState {
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
    Sha3_256(Sha3_256),
    Sha3_512(Sha3_512),
}

impl HashState {
    fn new(algorithm: HashAlgorithmId) -> Self {
        match algorithm {
            HashAlgorithmId::Sha256 => Self::Sha256(Sha256::new()),
            HashAlgorithmId::Sha384 => Self::Sha384(Sha384::new()),
            HashAlgorithmId::Sha512 => Self::Sha512(Sha512::new()),
            HashAlgorithmId::Sha3_256 => Self::Sha3_256(Sha3_256::new()),
            HashAlgorithmId::Sha3_512 => Self::Sha3_512(Sha3_512::new()),
        }
    }
}

impl IncrementalHasher for HashState {
    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha256(state) => state.update(bytes),
            Self::Sha384(state) => state.update(bytes),
            Self::Sha512(state) => state.update(bytes),
            Self::Sha3_256(state) => state.update(bytes),
            Self::Sha3_512(state) => state.update(bytes),
        }
    }

    fn digest(self: Box<Self>) -> Vec<u8> {
        match *self {
            Self::Sha256(state) => state.finalize().to_vec(),
            Self::Sha384(state) => state.finalize().to_vec(),
            Self::Sha512(state) => state.finalize().to_vec(),
            Self::Sha3_256(state) => state.finalize().to_vec(),
            Self::Sha3_512(state) => state.finalize().to_vec(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MajikHashHandler {
    algorithm: HashAlgorithmId,
}

pub type HashHandler = MajikHashHandler;

impl MajikHashHandler {
    pub(crate) const fn new(algorithm: HashAlgorithmId) -> Self {
        Self { algorithm }
    }

    pub fn id(self) -> HashAlgorithmId {
        self.algorithm
    }

    pub fn info(self) -> &'static HashAlgorithmInfo {
        HASH_ALGORITHMS
            .iter()
            .find(|entry| entry.id == self.algorithm)
            .expect("every handler ID is registered")
    }

    pub fn digest(self, input: &[u8]) -> Vec<u8> {
        let mut state = self.create();
        state.update(input);
        let output = state.digest();
        debug_assert_eq!(output.len(), self.info().digest_length_bytes);
        output
    }

    pub fn create(self) -> Box<dyn IncrementalHasher> {
        Box::new(HashState::new(self.algorithm))
    }
}

pub struct HashHandlerRegistry;

impl HashHandlerRegistry {
    pub fn get(algorithm: HashAlgorithmId) -> Option<MajikHashHandler> {
        HASH_ALGORITHMS
            .iter()
            .any(|entry| entry.id == algorithm)
            .then(|| MajikHashHandler::new(algorithm))
    }

    pub fn require(algorithm: HashAlgorithmId) -> MajikHashHandler {
        Self::get(algorithm).expect("HashAlgorithmId contains only registered variants")
    }

    pub fn list() -> &'static [HashAlgorithmInfo] {
        &HASH_ALGORITHMS
    }

    pub fn has(algorithm: HashAlgorithmId) -> bool {
        Self::get(algorithm).is_some()
    }
}

pub const HASH_HANDLER_REGISTRY: HashHandlerRegistry = HashHandlerRegistry;
