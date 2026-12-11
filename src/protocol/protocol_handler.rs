//! Shared version-neutral protocol operation contracts.
//!
//! These traits and named inputs are the Rust counterpart of
//! `protocol/protocol-handler.ts`. Version-specific wire models, options,
//! signers, and verification results remain associated types.

use jiff::Timestamp;
use majik_key::MajikKey;
use std::io::Read;

use crate::core::errors::MajikSignatureResult;

/// Logical version implemented by a protocol handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolVersion {
    /// Legacy fixed-field V1 signature protocol.
    V1,
    /// Current algorithm-agile V2 signature protocol.
    V2,
}

/// Named arguments for signing an in-memory byte sequence.
pub struct ProtocolSignInput<'a, TOptions> {
    /// Bytes to sign or verify.
    pub content: &'a [u8],
    /// Unlocked Majik Key used for the signing operation.
    pub key: &'a MajikKey,
    /// Optional protocol-specific operation options.
    pub options: Option<&'a TOptions>,
}

/// Named arguments for signing a streaming byte source.
pub struct ProtocolSignStreamInput<'a, 'stream, TOptions> {
    /// Mutable reader from which content is consumed incrementally.
    pub reader: &'a mut dyn Read,
    /// Unlocked Majik Key used for the signing operation.
    pub key: &'a MajikKey,
    /// Optional protocol-specific operation options.
    pub options: Option<&'a TOptions>,
    /// Streaming hash configuration, progress reporting, and cancellation controls.
    pub streaming: &'a mut crate::core::hash::streaming::StreamingHashOptions<'stream>,
}

/// Named arguments for verifying an in-memory byte sequence.
pub struct ProtocolVerifyInput<'a, TSignature, TSigner> {
    /// Bytes to sign or verify.
    pub content: &'a [u8],
    /// Parsed signature record to verify.
    pub signature: &'a TSignature,
    /// Caller-supplied signer model or trusted public-key material.
    pub signer: &'a TSigner,
    /// Optional verification-time override for expiry checks.
    pub now: Option<Timestamp>,
}

/// Named arguments for verifying a streaming byte source.
pub struct ProtocolVerifyStreamInput<'a, 'stream, TSignature, TSigner> {
    /// Mutable reader from which content is consumed incrementally.
    pub reader: &'a mut dyn Read,
    /// Parsed signature record to verify.
    pub signature: &'a TSignature,
    /// Caller-supplied signer model or trusted public-key material.
    pub signer: &'a TSigner,
    /// Optional verification-time override for expiry checks.
    pub now: Option<Timestamp>,
    /// Streaming hash configuration, progress reporting, and cancellation controls.
    pub streaming: &'a mut crate::core::hash::streaming::StreamingHashOptions<'stream>,
}

/// Named arguments for deriving the protocol's expected-signer model.
pub struct ProtocolExpectedSignerInput<'a> {
    /// Unlocked Majik Key used for the signing operation.
    pub key: &'a MajikKey,
}

/// Named arguments for deriving signer public keys from a MajikKey.
pub struct ProtocolPublicKeysInput<'a> {
    /// Unlocked Majik Key used for the signing operation.
    pub key: &'a MajikKey,
}

/// Named arguments for signing and embedding a file.
pub struct ProtocolFileSignInput<'a, TOptions> {
    /// File bytes passed to the protocol operation.
    pub file: &'a [u8],
    /// Unlocked Majik Key used for the signing operation.
    pub key: &'a MajikKey,
    /// Optional protocol-specific operation options.
    pub options: Option<&'a TOptions>,
}

/// Named arguments for signing a file while keeping its envelope detached.
pub struct ProtocolFileDetachedSignInput<'a, TOptions> {
    /// File bytes passed to the protocol operation.
    pub file: &'a [u8],
    /// Unlocked Majik Key used for the signing operation.
    pub key: &'a MajikKey,
    /// Optional protocol-specific operation options.
    pub options: Option<&'a TOptions>,
}

/// Named file input for protocol-specific parse, extract, or verification operations.
pub struct ProtocolFileInput<'a, TOptions> {
    /// File bytes passed to the protocol operation.
    pub file: &'a [u8],
    /// Optional protocol-specific operation options.
    pub options: Option<&'a TOptions>,
}

/// Named arguments for applying a protocol-specific envelope seal.
pub struct ProtocolSealFileInput<'a, TSealer, TOptions> {
    /// File bytes passed to the protocol operation.
    pub file: &'a [u8],
    /// Identity or key material authorizing the seal operation.
    pub sealer: &'a TSealer,
    /// Optional protocol-specific operation options.
    pub options: Option<&'a TOptions>,
}

/// Named arguments for signing a timestamp-authority request.
pub struct ProtocolSignTsaInput<'a, TRequest, TTsa, TOptions> {
    /// Prepared timestamp-authority digest request.
    pub request: &'a TRequest,
    /// Unlocked Majik Key used for the signing operation.
    pub key: &'a MajikKey,
    /// Timestamp-authority identity or descriptor.
    pub tsa: TTsa,
    /// Optional protocol-specific operation options.
    pub options: Option<&'a TOptions>,
}

/// Named arguments for signing a file bound to a protocol session context.
pub struct ProtocolSignSessionFileInput<'a, TOptions> {
    /// File bytes passed to the protocol operation.
    pub file: &'a [u8],
    /// Unlocked Majik Key used for the signing operation.
    pub key: &'a MajikKey,
    /// Optional protocol-specific operation options.
    pub options: &'a TOptions,
}

/// Named arguments for verifying a session-bound file and detached envelope.
pub struct ProtocolVerifySessionFileInput<'a, TEnvelope, TOptions> {
    /// File bytes passed to the protocol operation.
    pub file: &'a [u8],
    /// Detached envelope to verify against the supplied file bytes.
    pub envelope: &'a TEnvelope,
    /// Optional protocol-specific operation options.
    pub options: &'a TOptions,
}

/// Common signing, parsing, signer-derivation, and verification surface.
///
/// The associated types keep V1 and V2 records, options, signer models, and
/// verification results distinct while allowing generic callers to dispatch
/// through one version-aware contract.
pub trait ProtocolHandler {
    /// Parsed, version-specific signature record type.
    type Signature;
    /// Deserialized JSON model accepted by [`Self::parse_json`].
    type SignatureJson;
    /// Options accepted by this protocol's signing implementation.
    type SignOptions;
    /// Signer/key type accepted by verification operations.
    type Signer;
    /// Expected-signer type derived from a key and used as trusted verification input.
    type ExpectedSigner;
    /// Verification result returned for this protocol version.
    type Verification;

    /// Protocol version implemented by this handler.
    const VERSION: ProtocolVersion;

    /// Return the logical version implemented by this handler.
    fn version(&self) -> ProtocolVersion {
        Self::VERSION
    }

    /// Create a signature for the supplied in-memory content.
    ///
    /// # Errors
    /// Returns an error when key material, options, content metadata, or the selected
    /// algorithm profile is invalid, or when signing fails.
    fn sign(&self, input: ProtocolSignInput<'_, Self::SignOptions>) -> MajikSignatureResult<Self::Signature>;

    /// Sign reader content without materializing the complete input.
    fn sign_stream(
        &self,
        input: ProtocolSignStreamInput<'_, '_, Self::SignOptions>,
    ) -> MajikSignatureResult<Self::Signature>;

    /// Parse and structurally validate this protocol's JSON signature model.
    ///
    /// Parsing does not establish signer trust or verify the signature.
    ///
    /// # Errors
    /// Returns an error when the JSON model violates this protocol's schema.
    fn parse_json(&self, input: Self::SignatureJson) -> MajikSignatureResult<Self::Signature>;

    /// Derive the protocol-specific expected-signer descriptor from a caller-held key.
    ///
    /// This is a convenience for extracting public keys, not a trust decision.
    /// The application must decide whether the resulting signer identity is trusted.
    ///
    /// # Errors
    /// Returns an error when a required public key is unavailable or unsupported.
    fn expected_signer_from_key(
        &self,
        input: ProtocolExpectedSignerInput<'_>,
    ) -> MajikSignatureResult<Self::ExpectedSigner>;

    /// Verify content against a parsed record and caller-supplied signer material.
    ///
    /// # Errors
    /// Returns an error for invalid inputs, mismatched protocol/key types, or an
    /// internal verification failure. A well-formed but invalid signature is
    /// represented by the protocol's verification result.
    fn verify(
        &self,
        input: ProtocolVerifyInput<'_, Self::Signature, Self::Signer>,
    ) -> MajikSignatureResult<Self::Verification>;

    /// Verify reader content without materializing the complete input.
    fn verify_stream(
        &self,
        input: ProtocolVerifyStreamInput<'_, '_, Self::Signature, Self::Signer>,
    ) -> MajikSignatureResult<Self::Verification>;
}

/// Named arguments for verifying file bytes against a separately supplied envelope.
pub struct ProtocolFileVerifyInput<'a, TSigner, TOptions> {
    /// File bytes passed to the protocol operation.
    pub file: &'a [u8],
    /// Caller-supplied signer model or trusted public-key material.
    pub signer: &'a TSigner,
    /// Optional protocol-specific operation options.
    pub options: Option<&'a TOptions>,
}

/// Named arguments for verifying file bytes against a separately supplied envelope.
pub struct ProtocolFileDetachedVerifyInput<'a, TEnvelope, TSigner, TOptions> {
    /// File bytes passed to the protocol operation.
    pub file: &'a [u8],
    /// Detached envelope to verify against the supplied file bytes.
    pub envelope: TEnvelope,
    /// Caller-supplied signer model or trusted public-key material.
    pub signer: &'a TSigner,
    /// Optional protocol-specific operation options.
    pub options: Option<&'a TOptions>,
}

/// Options for sealing a V1 file envelope.
#[derive(Debug, Clone, Default)]
pub struct ProtocolSealFileOptionsV1 {
    /// Optional MIME type hint used to select a file handler.
    pub mime_type: Option<String>,
    /// Optional timestamp override; omitted values use the implementation default.
    pub timestamp: Option<String>,
}

/// Options for sealing a V2 file envelope.
#[derive(Debug, Clone, Default)]
pub struct ProtocolSealFileOptionsV2 {
    /// Optional timestamp override; omitted values use the implementation default.
    pub timestamp: Option<String>,
    /// Optional MIME type hint used to select a file handler.
    pub mime_type: Option<String>,
    /// Force the generic fallback file handler instead of format-specific handling.
    pub force_fallback: bool,
    /// Optional digest algorithm used for the seal commitment.
    pub hash_algorithm: Option<crate::core::hash::HashAlgorithmId>,
}

/// V1 timestamp-authority options.
#[derive(Debug, Clone, Default)]
pub struct ProtocolSignTsaOptionsV1 {
    /// Optional timestamp override; omitted values use the implementation default.
    pub timestamp: Option<String>,
}

/// File, detached-evidence, seal, and TSA operations shared by versioned handlers.
///
/// This companion trait preserves the existing record-level `ProtocolHandler`
/// contract while exposing the remaining TypeScript `ProtocolHandler`
/// operations through a common set of associated protocol types.
pub trait ProtocolFileHandler: ProtocolHandler {
    /// Options for embedding a signature in a file.
    type FileSignOptions;
    /// Result returned after embedding a signature.
    type FileSignResult;
    /// Options for creating a detached file signature.
    type FileDetachedSignOptions;
    /// Result containing clean file bytes and detached signature evidence.
    type FileDetachedSignResult;
    /// Options for file verification, including trusted signer inputs.
    type FileVerifyOptions;
    /// Version-specific detached envelope input type.
    type FileEnvelope;
    /// Aggregate verification result for a file.
    type FileVerification;
    /// Identity or key type permitted to seal an envelope.
    type Sealer;
    /// Options controlling the envelope-seal operation.
    type SealOptions;
    /// Result returned after sealing an envelope.
    type SealResult;
    /// Prepared request type accepted by the timestamp-authority operation.
    type TsaRequest;
    /// Timestamp-authority identity type included in the token payload.
    type TsaIdentity;
    /// Options accepted when issuing a timestamp token.
    type TsaOptions;
    /// Timestamp-token type produced by this protocol.
    type Timestamp;

    /// Sign a file and embed the protocol envelope into its supported format.
    fn sign_file(
        &self,
        input: ProtocolFileSignInput<'_, Self::FileSignOptions>,
    ) -> MajikSignatureResult<Self::FileSignResult>;

    /// Sign a file while returning the evidence separately from the clean file bytes.
    fn sign_file_detached(
        &self,
        input: ProtocolFileDetachedSignInput<'_, Self::FileDetachedSignOptions>,
    ) -> MajikSignatureResult<Self::FileDetachedSignResult>;

    /// Extract an embedded envelope and verify it using the provided signer input.
    fn verify_file(
        &self,
        input: ProtocolFileVerifyInput<'_, Self::Signer, Self::FileVerifyOptions>,
    ) -> MajikSignatureResult<Self::FileVerification>;

    /// Verify file bytes against an explicitly supplied detached envelope.
    fn verify_file_detached(
        &self,
        input: ProtocolFileDetachedVerifyInput<'_, Self::FileEnvelope, Self::Signer, Self::FileVerifyOptions>,
    ) -> MajikSignatureResult<Self::FileVerification>;

    /// Apply or update the protocol-specific integrity seal on an envelope.
    fn seal_file(
        &self,
        input: ProtocolSealFileInput<'_, Self::Sealer, Self::SealOptions>,
    ) -> MajikSignatureResult<Self::SealResult>;

    /// Issue a timestamp token for a prepared digest request.
    ///
    /// # Trust boundary
    /// Token issuance is a separate operation from obtaining a trusted timestamp
    /// from an external authority. Applications must protect the TSA signing key.
    fn sign_tsa(
        &self,
        input: ProtocolSignTsaInput<'_, Self::TsaRequest, Self::TsaIdentity, Self::TsaOptions>,
    ) -> MajikSignatureResult<Self::Timestamp>;
}
