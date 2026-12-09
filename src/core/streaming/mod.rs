//! Deprecated compatibility namespace for the TypeScript `core/streaming/` facade.
//!
//! The implementation is shared with `core::hash::streaming`. These modules
//! preserve the corresponding source-module boundaries and avoid maintaining
//! duplicate hashing implementations.

pub mod config;
pub mod sha256_stream;
pub mod strategy;
pub mod types;

pub use config::*;
pub use sha256_stream::{hash_bytes_auto, hash_reader};
pub use strategy::*;
pub use types::*;
