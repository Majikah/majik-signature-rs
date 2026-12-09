//! Shared V2-first file-embedding facade, matching the TypeScript SDK.
//!
//! Legacy file workflows remain available explicitly through
//! `MajikSignatureEmbedV1`; new unsuffixed operations use the V2 protocol.

/// Explicit legacy V1 file orchestration.
pub use crate::protocol::v1::embed::MajikSignatureEmbed as MajikSignatureEmbedV1;

/// Current V2-first file orchestration.
pub use crate::protocol::v2::embed::MajikSignatureEmbedV2 as MajikSignatureEmbed;
