//! V1 protocol handler, separate from the V1 signature-record value object.
//!
//! This mirrors TypeScript's `MajikSignatureV1` handler and
//! `MajikSignatureRecordV1` record distinction. The original `MajikSignature`
//! record remains available for source compatibility.

use jiff::Timestamp;
use majik_key::MajikKey;

use crate::core::errors::MajikSignatureResult;
use crate::core::signature::DEFAULT_SIGNATURE_ALGORITHMS;
use crate::protocol::envelope_handler::EnvelopeHandler;
use crate::protocol::protocol_handler::{
    ProtocolExpectedSignerInput, ProtocolHandler, ProtocolSignInput, ProtocolSignStreamInput,
    ProtocolVerifyInput, ProtocolVerifyStreamInput, ProtocolVersion,
};
use crate::protocol::v1::envelope::MajikSignatureEnvelope;
use crate::protocol::v1::signature::{MajikSignature, MajikSignatureRecordV1};
use crate::protocol::v1::types::{
    ExpectedSigner, MajikSignatureJSON, MajikSignerPublicKeys, SignOptions, VerificationResult,
};

/// Explicit V1 operation handler.
#[derive(Debug, Clone, Copy, Default)]
pub struct MajikSignatureV1;

impl MajikSignatureV1 {
    /// Serialized protocol version handled by this facade.
    pub const VERSION: u8 = 1;

    pub fn version(&self) -> u8 {
        Self::VERSION
    }

    /// Sign content using the frozen V1 hybrid signature profile.
    pub fn sign(
        &self,
        content: &[u8],
        key: &MajikKey,
        options: Option<&SignOptions>,
    ) -> MajikSignatureResult<MajikSignatureRecordV1> {
        MajikSignatureRecordV1::sign(content, key, options)
    }

    /// Sign reader content without materializing the complete input.
    pub fn sign_stream(
        &self,
        reader: &mut dyn std::io::Read,
        key: &MajikKey,
        options: Option<&SignOptions>,
        streaming: &mut crate::core::hash::streaming::StreamingHashOptions<'_>,
    ) -> MajikSignatureResult<MajikSignatureRecordV1> {
        MajikSignatureRecordV1::sign_reader_with_options(reader, key, options, streaming)
    }

    /// Verify reader content against a V1 record and independently supplied public keys.
    pub fn verify_stream<S: crate::protocol::v1::signature::SignatureLike + ?Sized>(
        &self,
        reader: &mut dyn std::io::Read,
        signature: &S,
        signer: &MajikSignerPublicKeys,
        now: Option<Timestamp>,
        streaming: &mut crate::core::hash::streaming::StreamingHashOptions<'_>,
    ) -> MajikSignatureResult<VerificationResult> {
        MajikSignatureRecordV1::verify_reader_with_options(
            &mut reader,
            signature,
            signer,
            now,
            streaming,
        )
    }

    /// Parse and structurally validate a V1 JSON record.
    pub fn from_json(&self, input: MajikSignatureJSON) -> MajikSignatureResult<MajikSignatureRecordV1> {
        MajikSignature::from_json(&input)
    }

    /// Derive the legacy allowlist representation from a MajikKey.
    pub fn expected_signer_from_key(&self, key: &MajikKey) -> MajikSignatureResult<ExpectedSigner> {
        MajikSignature::expected_signer_from_key(key)
    }

    /// Extract V1's Ed25519 and ML-DSA-87 signer public keys from a MajikKey.
    pub fn public_keys_from_majik_key(&self, key: &MajikKey) -> MajikSignatureResult<MajikSignerPublicKeys> {
        MajikSignature::public_keys_from_majik_key(key)
    }

    /// Verify a V1 record against caller-supplied trusted public keys.
    pub fn verify(
        &self,
        content: &[u8],
        signature: &MajikSignatureRecordV1,
        signer: &MajikSignerPublicKeys,
        now: Option<Timestamp>,
    ) -> MajikSignatureResult<VerificationResult> {
        MajikSignatureRecordV1::verify(content, signature, signer, now)
    }
}

impl ProtocolHandler for MajikSignatureV1 {
    type Signature = MajikSignatureRecordV1;
    type SignatureJson = MajikSignatureJSON;
    type SignOptions = SignOptions;
    type Signer = MajikSignerPublicKeys;
    type ExpectedSigner = ExpectedSigner;
    type Verification = VerificationResult;

    const VERSION: ProtocolVersion = ProtocolVersion::V1;

    fn sign(&self, input: ProtocolSignInput<'_, Self::SignOptions>) -> MajikSignatureResult<Self::Signature> {
        MajikSignatureV1::sign(self, input.content, input.key, input.options)
    }

    fn sign_stream(
        &self,
        input: ProtocolSignStreamInput<'_, '_, Self::SignOptions>,
    ) -> MajikSignatureResult<Self::Signature> {
        MajikSignatureV1::sign_stream(
            self,
            input.reader,
            input.key,
            input.options,
            input.streaming,
        )
    }

    fn parse_json(&self, input: Self::SignatureJson) -> MajikSignatureResult<Self::Signature> {
        MajikSignatureV1::from_json(self, input)
    }

    fn expected_signer_from_key(
        &self,
        input: ProtocolExpectedSignerInput<'_>,
    ) -> MajikSignatureResult<Self::ExpectedSigner> {
        MajikSignatureV1::expected_signer_from_key(self, input.key)
    }

    fn verify(
        &self,
        input: ProtocolVerifyInput<'_, Self::Signature, Self::Signer>,
    ) -> MajikSignatureResult<Self::Verification> {
        MajikSignatureV1::verify(self, input.content, input.signature, input.signer, input.now)
    }

    fn verify_stream(
        &self,
        input: ProtocolVerifyStreamInput<'_, '_, Self::Signature, Self::Signer>,
    ) -> MajikSignatureResult<Self::Verification> {
        MajikSignatureV1::verify_stream(
            self,
            input.reader,
            input.signature,
            input.signer,
            input.now,
            input.streaming,
        )
    }
}

impl EnvelopeHandler for MajikSignatureEnvelope {
    type Signature = MajikSignatureJSON;

    const VERSION: ProtocolVersion = ProtocolVersion::V1;
    const ALLOWED_SIGNING_ALGORITHMS: &'static [&'static str] = &DEFAULT_SIGNATURE_ALGORITHMS;

    fn signatures(&self) -> &[Self::Signature] {
        MajikSignatureEnvelope::signatures(self)
    }
}
