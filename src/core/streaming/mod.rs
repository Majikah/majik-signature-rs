//! Compatibility re-exports for the established streaming API.
//!
//! The implementation now lives under `core::hash::streaming`, matching the
//! TypeScript SDK. New code should import that path directly.

pub use crate::core::hash::streaming::*;
