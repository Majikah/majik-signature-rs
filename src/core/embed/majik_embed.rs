//! Stable shared-namespace facade for the Rust file-embedding API.
//!
//! The TypeScript counterpart delegates its default unsuffixed operations to
//! V2 and retains V1 as an explicit compatibility handler. The Rust V2
//! file-format orchestration is not complete yet, so this module exposes the
//! existing production V1 implementation under the shared core path without
//! claiming V2 delegation.
//!
//! New Rust integrations that require algorithm-agile V2 signatures should
//! compose `core::embed::FormatHandler` with `protocol::v2` signing until the
//! V2 file orchestration module is ported.

/// Existing V1 format-aware file embedding implementation.
pub use crate::protocol::v1::embed::MajikSignatureEmbed as MajikSignatureEmbedV1;

/// Current shared Rust embed facade. It intentionally aliases V1 until V2
/// file orchestration reaches feature parity.
pub type MajikSignatureEmbed = MajikSignatureEmbedV1;
