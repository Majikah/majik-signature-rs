//! Hash algorithms, value objects, validators, streaming, and legacy compatibility helpers.

pub mod handler;
pub mod legacy;
pub mod majik_hash;
pub mod registry;
pub mod streaming;
pub mod validator;

pub use handler::{
    HashHandler, HashHandlerRegistry, IncrementalHasher, MajikHashHandler, HASH_HANDLER_REGISTRY,
};
pub use legacy::{base64_to_bytes, bytes_to_base64, hash_content, sha256_bytes};
pub use majik_hash::{
    HashEntry, MajikHash, MajikHashBase64JSON, MajikHashCBOR, MajikHashJSON, MajikHashWriter,
};
pub use registry::{HashAlgorithmId, HashAlgorithmInfo, HASH_ALGORITHMS};
pub use validator::{HashValidator, ParsedHashDigest};
