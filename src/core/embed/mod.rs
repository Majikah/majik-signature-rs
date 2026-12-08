//! Port of `core/embed/`.

/// Canonical file-byte preparation and format-aware stripping helpers.
pub mod canonical;
/// Shared identifiers and names used by embedded file-format handlers.
pub mod constants;
/// Generic trailing-block fallback handler for formats without a native metadata container.
pub mod fallback;
/// Built-in format-specific embedding and extraction handlers.
pub mod handlers;
/// Registry used to select a format handler from MIME type and file bytes.
pub mod registry;
/// Shared handler contracts for format-specific embedding and extraction.
pub mod types;
/// Binary and text helpers shared by embedded-format handlers.
pub mod utils;
/// Bounded ZIP read/write helpers used for Office and archive-based formats.
pub mod zipio;
