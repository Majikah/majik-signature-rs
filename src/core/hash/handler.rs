//! Uniform one-shot and incremental hashing adapters, matching core/hash/handler.ts.

use sha2::{Digest, Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_512};

use crate::core::hash::registry::{HashAlgorithmId, HashAlgorithmInfo, HASH_ALGORITHMS};

/// Incremental interface implemented by each registered hash algorithm.
pub trait IncrementalHasher {
    /// Add another content chunk to the running digest state.
    fn update(&mut self, bytes: &[u8]);
    /// Consume the hasher and return the final raw digest bytes.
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
/// Type-safe adapter for one registered digest algorithm.
pub struct MajikHashHandler {
    algorithm: HashAlgorithmId,
}

/// Compatibility alias for [`MajikHashHandler`].
pub type HashHandler = MajikHashHandler;

impl MajikHashHandler {
    pub(crate) const fn new(algorithm: HashAlgorithmId) -> Self {
        Self { algorithm }
    }

    /// Return the algorithm identifier handled by this adapter.
    pub fn id(self) -> HashAlgorithmId {
        self.algorithm
    }

    /// Return the registered metadata for this adapter.
    pub fn info(self) -> &'static HashAlgorithmInfo {
        HASH_ALGORITHMS
            .iter()
            .find(|entry| entry.id == self.algorithm)
            .expect("every handler ID is registered")
    }

    /// Compute a one-shot digest of the supplied content.
    pub fn digest(self, input: &[u8]) -> Vec<u8> {
        let mut state = self.create();
        state.update(input);
        let output = state.digest();
        debug_assert_eq!(output.len(), self.info().digest_length_bytes);
        output
    }

    /// Create a fresh incremental hasher for this algorithm.
    pub fn create(self) -> Box<dyn IncrementalHasher> {
        Box::new(HashState::new(self.algorithm))
    }
}

/// Lookup facade for the hash implementations registered in this build.
pub struct HashHandlerRegistry;

impl HashHandlerRegistry {
    /// Return the handler for `algorithm`, if it is registered.
    pub fn get(algorithm: HashAlgorithmId) -> Option<MajikHashHandler> {
        HASH_ALGORITHMS.iter().any(|entry| entry.id == algorithm).then(|| MajikHashHandler::new(algorithm))
    }

    /// Return the handler for a known [`HashAlgorithmId`].
    ///
    /// # Panics
    /// Panics only if the enum and the static registry become inconsistent.
    pub fn require(algorithm: HashAlgorithmId) -> MajikHashHandler {
        Self::get(algorithm).expect("HashAlgorithmId contains only registered variants")
    }

    /// Return metadata for all registered hash algorithms.
    pub fn list() -> &'static [HashAlgorithmInfo] {
        &HASH_ALGORITHMS
    }

    /// Return whether a handler is registered for this algorithm.
    pub fn has(algorithm: HashAlgorithmId) -> bool {
        Self::get(algorithm).is_some()
    }
}

/// Zero-sized registry value for callers that prefer a constant registry handle.
pub const HASH_HANDLER_REGISTRY: HashHandlerRegistry = HashHandlerRegistry;
