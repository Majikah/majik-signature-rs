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
    V1,
    V2,
}

/// Named arguments for signing an in-memory byte sequence.
pub struct ProtocolSignInput<'a, TOptions> {
    pub content: &'a [u8],
    pub key: &'a MajikKey,
    pub options: Option<&'a TOptions>,
}

/// Named arguments for signing a streaming byte source.
pub struct ProtocolSignStreamInput<'a, 'stream, TOptions> {
    pub reader: &'a mut dyn Read,
    pub key: &'a MajikKey,
    pub options: Option<&'a TOptions>,
    pub streaming: &'a mut crate::core::hash::streaming::StreamingHashOptions<'stream>,
}

/// Named arguments for verifying an in-memory byte sequence.
pub struct ProtocolVerifyInput<'a, TSignature, TSigner> {
    pub content: &'a [u8],
    pub signature: &'a TSignature,
    pub signer: &'a TSigner,
    pub now: Option<Timestamp>,
}

/// Named arguments for verifying a streaming byte source.
pub struct ProtocolVerifyStreamInput<'a, 'stream, TSignature, TSigner> {
    pub reader: &'a mut dyn Read,
    pub signature: &'a TSignature,
    pub signer: &'a TSigner,
    pub now: Option<Timestamp>,
    pub streaming: &'a mut crate::core::hash::streaming::StreamingHashOptions<'stream>,
}

/// Named arguments for deriving the protocol's expected-signer model.
pub struct ProtocolExpectedSignerInput<'a> {
    pub key: &'a MajikKey,
}

/// Named arguments for deriving signer public keys from a MajikKey.
pub struct ProtocolPublicKeysInput<'a> {
    pub key: &'a MajikKey,
}

/// Named arguments for signing and embedding a file.
pub struct ProtocolFileSignInput<'a, TOptions> {
    pub file: &'a [u8],
    pub key: &'a MajikKey,
    pub options: Option<&'a TOptions>,
}

/// Named arguments for signing a file while keeping its envelope detached.
pub struct ProtocolFileDetachedSignInput<'a, TOptions> {
    pub file: &'a [u8],
    pub key: &'a MajikKey,
    pub options: Option<&'a TOptions>,
}

/// Named file input for protocol-specific parse, extract, or verification operations.
pub struct ProtocolFileInput<'a, TOptions> {
    pub file: &'a [u8],
    pub options: Option<&'a TOptions>,
}

/// Named arguments for applying a protocol-specific envelope seal.
pub struct ProtocolSealFileInput<'a, TSealer, TOptions> {
    pub file: &'a [u8],
    pub sealer: &'a TSealer,
    pub options: Option<&'a TOptions>,
}

/// Named arguments for signing a timestamp-authority request.
pub struct ProtocolSignTsaInput<'a, TRequest, TTsa, TOptions> {
    pub request: &'a TRequest,
    pub key: &'a MajikKey,
    pub tsa: &'a TTsa,
    pub options: Option<&'a TOptions>,
}

/// Named arguments for signing a file bound to a protocol session context.
pub struct ProtocolSignSessionFileInput<'a, TOptions> {
    pub file: &'a [u8],
    pub key: &'a MajikKey,
    pub options: &'a TOptions,
}

/// Named arguments for verifying a session-bound file and detached envelope.
pub struct ProtocolVerifySessionFileInput<'a, TEnvelope, TOptions> {
    pub file: &'a [u8],
    pub envelope: &'a TEnvelope,
    pub options: &'a TOptions,
}

/// Common signing, parsing, signer-derivation, and verification surface.
///
/// The associated types keep V1 and V2 records, options, signer models, and
/// verification results distinct while allowing generic callers to dispatch
/// through one version-aware contract.
pub trait ProtocolHandler {
    type Signature;
    type SignatureJson;
    type SignOptions;
    type Signer;
    type ExpectedSigner;
    type Verification;

    const VERSION: ProtocolVersion;

    fn version(&self) -> ProtocolVersion {
        Self::VERSION
    }

    fn sign(&self, input: ProtocolSignInput<'_, Self::SignOptions>) -> MajikSignatureResult<Self::Signature>;

    /// Sign reader content without materializing the complete input.
    fn sign_stream(
        &self,
        input: ProtocolSignStreamInput<'_, '_, Self::SignOptions>,
    ) -> MajikSignatureResult<Self::Signature>;

    fn parse_json(&self, input: Self::SignatureJson) -> MajikSignatureResult<Self::Signature>;

    fn expected_signer_from_key(
        &self,
        input: ProtocolExpectedSignerInput<'_>,
    ) -> MajikSignatureResult<Self::ExpectedSigner>;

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
