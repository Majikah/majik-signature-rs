//! Shared, version-neutral implementation infrastructure.

/// CBOR codec and JSON-compatible wire adapters for signature/envelope containers.
pub mod algorithm_policy;
/// CBOR codec and JSON-compatible wire adapters for signature/envelope containers.
pub mod cbor;
/// Locale-compatible Base64 ordering helpers shared with the TypeScript implementation.
pub mod collate;
/// Cryptographic protocol domains, wire versions, media types, and parser limits.
pub mod constants;
/// Shared file-format handling, registries, and embedded-envelope transport codecs.
pub mod embed;
/// Typed error and result types used by the public crate API.
pub mod errors;
/// Hash algorithms, values, registry, validators, and streaming hash implementation.
pub mod hash;
/// Chronological signing-order verification and result types.
pub mod order;
/// Canonical signing-payload builders shared by sign and verify operations.
pub mod payload;
/// Deterministic-CBOR canonical payload builders for logical V3 records.
pub mod payload_v3;
/// Defensive helpers for untrusted JSON-derived protocol input.
pub mod security;
/// SignRoom session-context schema and canonical context hash builder.
pub mod session_context;
/// Signature primitive adapters, algorithm registry, and validation.
pub mod signature;
/// Compatibility facade for experimental image-stamp APIs.
pub mod stamp;
/// Compatibility facade for bounded-memory hash streaming.
pub mod streaming;
/// Timestamp parsing and normalization helpers used by verification.
pub mod time;
/// Caller-configured signer identity and key lifecycle trust.
pub mod trust;
/// Input shape, size, encoding, and metadata validation helpers.
pub mod validator;

/// ECMAScript-compatible whitespace handling shared by cross-language protocol validators.
pub(crate) mod text;

/// Shared protocol contracts and typed versioned implementation registry.
pub mod implementations;
