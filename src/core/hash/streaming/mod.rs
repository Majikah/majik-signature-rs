//! Bounded-memory content hashing, streaming readers, and batch streaming contracts.
//!
//! Mirrors the TypeScript implementation at `core/hash/streaming/`. The
//! `core::streaming` module is retained as a compatibility re-export.

pub mod config;
#[path = "sha256_stream.rs"]
pub mod sha256;
pub mod strategy;
pub mod types;

pub use config::*;
pub use sha256::{hash_bytes_auto, hash_reader};
pub use strategy::HashStrategy;
pub use types::{
    BatchStreamingOptions, StreamingBatchFileInput, StreamingBatchProgress, StreamingBatchVerifyInput,
    StreamingHashOptions, StreamingHashProgress, StreamingHashResult,
};
