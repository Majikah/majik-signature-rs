//! Bounded-memory content hashing, streaming readers, and batch streaming contracts.
//!
//! Mirrors the TypeScript implementation at `core/hash/streaming/`. The
//! `core::streaming` module is retained as a compatibility re-export.

pub mod config;
pub mod majik_hash_stream;
pub mod sha256;
pub mod sha256_stream;
pub mod strategy;
pub mod types;

pub use config::*;
pub use majik_hash_stream::{hash_reader_with_algorithm, MajikHashStreamResult};
pub use sha256_stream::{hash_bytes_auto, hash_reader};
pub use strategy::HashStrategy;
pub use types::{
    BatchStreamingOptions, StreamingBatchFileInput, StreamingBatchProgress, StreamingBatchVerifyInput,
    StreamingHashOptions, StreamingHashProgress, StreamingHashResult,
};
