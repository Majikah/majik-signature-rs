//! Compatibility facade for the experimental image-stamp API.
//!
//! The implementation lives in `crate::experimental::stamp`, mirroring the
//! TypeScript SDK. This module is retained so existing Rust imports continue
//! to compile.

pub mod core;
pub mod image_signature;

pub use image_signature::*;
