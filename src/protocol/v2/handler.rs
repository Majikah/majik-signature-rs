//! V2 protocol handler for versioned signing and verification operations.

use jiff::Timestamp;
use majik_key::MajikKey;

use crate::core::errors::MajikSignatureResult;
use crate::core::signature::DEFAULT_SIGNATURE_ALGORITHMS;
use crate::protocol::protocol_handler::{
    ProtocolExpectedSignerInput, ProtocolHandler, ProtocolSignInput, ProtocolSignStreamInput,
    ProtocolVerifyInput, ProtocolVerifyStreamInput, ProtocolVersion,
};
use crate::protocol::v2::signature::MajikSignatureRecordV2;
use crate::protocol::v2::types::{
    ExpectedSignerV2, MajikSignatureV2JSON, SignOptionsV2, VerificationResultV2,
};

/// Explicit V2 protocol handler. Record operations delegate to the V2 value object.
#[derive(Debug, Clone, Copy, Default)]
pub struct MajikSignatureV2;

impl MajikSignatureV2 {
    /// Serialized protocol version handled by this facade.
    pub const VERSION: u8 = 2;

    pub fn version(&self) -> u8 {
        Self::VERSION
    }

    /// Sign content using V2 and the selected algorithm set.
    pub fn sign(
        &self,
        content: &[u8],
        key: &MajikKey,
        options: Option<&SignOptionsV2>,
    ) -> MajikSignatureResult<MajikSignatureRecordV2> {
        MajikSignatureRecordV2::sign(content, key, options)
    }

    /// Sign reader content without materializing the complete input.
    pub fn sign_stream(
        &self,
        reader: &mut dyn std::io::Read,
        key: &MajikKey,
        options: Option<&SignOptionsV2>,
        streaming: &mut crate::core::hash::streaming::StreamingHashOptions<'_>,
    ) -> MajikSignatureResult<MajikSignatureRecordV2> {
        MajikSignatureRecordV2::sign_stream(reader, key, options, streaming)
    }

    /// Verify reader content against a V2 record and independently trusted signer.
    pub fn verify_stream(
        &self,
        reader: &mut dyn std::io::Read,
        signature: &MajikSignatureRecordV2,
        signer: &ExpectedSignerV2,
        now: Option<Timestamp>,
        streaming: &mut crate::core::hash::streaming::StreamingHashOptions<'_>,
    ) -> MajikSignatureResult<VerificationResultV2> {
        signature.verify_stream(reader, signer, now, streaming)
    }

    /// Parse and structurally validate a V2 JSON record.
    pub fn from_json(&self, input: MajikSignatureV2JSON) -> MajikSignatureResult<MajikSignatureRecordV2> {
        MajikSignatureRecordV2::from_json(input)
    }

    /// Derive the V2 algorithm-aware trusted signer descriptor from a MajikKey.
    pub fn expected_signer_from_key(&self, key: &MajikKey) -> MajikSignatureResult<ExpectedSignerV2> {
        let algorithms = DEFAULT_SIGNATURE_ALGORITHMS.map(str::to_owned);
        ExpectedSignerV2::from_majik_key(key, &algorithms)
    }

    /// Verify a record against the caller-supplied trusted signer descriptor.
    pub fn verify(
        &self,
        content: &[u8],
        signature: &MajikSignatureRecordV2,
        signer: &ExpectedSignerV2,
        now: Option<Timestamp>,
    ) -> MajikSignatureResult<VerificationResultV2> {
        signature.verify(content, signer, now)
    }
    /// Sign and embed a complete V2 envelope in a supported file.
    pub fn sign_file(
        &self,
        file: &[u8],
        key: &MajikKey,
        options: Option<&crate::protocol::v2::embed::SignFileV2Options>,
    ) -> MajikSignatureResult<crate::protocol::v2::embed::SignFileV2Result> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::sign_file(file, key, options)
    }

    /// Sign a file and return its V2 envelope as a detached MJKSIG sidecar.
    pub fn sign_file_detached(
        &self,
        file: &[u8],
        key: &MajikKey,
        options: Option<&crate::protocol::v2::embed::SignFileV2Options>,
    ) -> MajikSignatureResult<crate::protocol::v2::embed::SignFileDetachedV2Result> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::sign_file_detached(file, key, options)
    }

    /// Extract and verify every V2 signer record in an embedded file.
    pub fn verify_file(
        &self,
        file: &[u8],
        options: Option<&crate::protocol::v2::embed::VerifyFileV2Options>,
    ) -> MajikSignatureResult<crate::protocol::v2::embed::FileVerificationV2> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::verify_file(file, options)
    }

    /// Verify a V2 file against an explicitly supplied detached envelope.
    pub fn verify_file_detached(
        &self,
        file: &[u8],
        envelope: &crate::protocol::v2::embed::EnvelopeInputV2,
        options: Option<&crate::protocol::v2::embed::VerifyFileV2Options>,
    ) -> MajikSignatureResult<crate::protocol::v2::embed::FileVerificationV2> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::verify_file_detached(file, envelope, options)
    }

    /// Extract a V2 envelope from a file, migrating a supported legacy V1 envelope on read.
    pub fn extract_envelope(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> MajikSignatureResult<Option<(MajikSignatureV2JSON, String, String)>> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::extract_envelope(file, mime_type, force_fallback)
    }

    /// Seal an embedded V2 envelope without changing any signer record.
    pub fn seal_file(
        &self,
        file: &[u8],
        sealed_by: &str,
        timestamp: Option<&str>,
        mime_type: Option<&str>,
        force_fallback: bool,
        hash_algorithm: Option<crate::core::hash::HashAlgorithmId>,
    ) -> MajikSignatureResult<(Vec<u8>, crate::protocol::v2::types::MultiSigEnvelopeV2JSON, String, String)>
    {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::seal_file(
            file,
            sealed_by,
            timestamp,
            mime_type,
            force_fallback,
            hash_algorithm,
        )
    }

    /// Issue a V2 TSA token for the requested content or signature-attestation digest.
    pub fn sign_tsa(
        &self,
        request: &crate::protocol::v2::types::MajikTsaRequestV2,
        key: &MajikKey,
        tsa: crate::protocol::v2::types::TsaIdentityV2,
        options: Option<&crate::protocol::v2::types::SignTsaOptionsV2>,
    ) -> MajikSignatureResult<crate::protocol::v2::types::MajikTimestampV2> {
        MajikSignatureRecordV2::sign_tsa(request, key, tsa, options)
    }

    /// Verify a V2 TSA token, optionally against an independent trusted signer.
    pub fn verify_tsa(
        &self,
        signature: &MajikSignatureRecordV2,
        trusted_tsa_signer: Option<&ExpectedSignerV2>,
    ) -> MajikSignatureResult<crate::protocol::v2::types::TsaVerificationResultV2> {
        signature.verify_tsa(trusted_tsa_signer)
    }

    /// Create a detached V2 SignRoom signature with its authoritative session context.
    pub fn sign_session_file(
        &self,
        file: &[u8],
        key: &MajikKey,
        options: &crate::protocol::v2::types::SessionFileSignOptionsV2,
    ) -> MajikSignatureResult<crate::protocol::v2::session::SessionFileSignResultV2> {
        crate::protocol::v2::session::MajikSignatureSessionV2::sign_file(file, key, options)
    }

    /// Verify V2 SignRoom evidence, all participant trust inputs, and session/revision commitments.
    pub fn verify_session_file(
        &self,
        file: &[u8],
        envelope: &crate::protocol::v2::embed::EnvelopeInputV2,
        options: &crate::protocol::v2::types::SessionFileVerifyOptionsV2,
    ) -> MajikSignatureResult<crate::protocol::v2::types::SessionFileVerificationResultV2> {
        crate::protocol::v2::session::MajikSignatureSessionV2::verify_file(file, envelope, options)
    }
}

impl ProtocolHandler for MajikSignatureV2 {
    type Signature = MajikSignatureRecordV2;
    type SignatureJson = MajikSignatureV2JSON;
    type SignOptions = SignOptionsV2;
    type Signer = ExpectedSignerV2;
    type ExpectedSigner = ExpectedSignerV2;
    type Verification = VerificationResultV2;

    const VERSION: ProtocolVersion = ProtocolVersion::V2;

    fn sign(&self, input: ProtocolSignInput<'_, Self::SignOptions>) -> MajikSignatureResult<Self::Signature> {
        MajikSignatureV2::sign(self, input.content, input.key, input.options)
    }

    fn sign_stream(
        &self,
        input: ProtocolSignStreamInput<'_, '_, Self::SignOptions>,
    ) -> MajikSignatureResult<Self::Signature> {
        MajikSignatureV2::sign_stream(self, input.reader, input.key, input.options, input.streaming)
    }

    fn parse_json(&self, input: Self::SignatureJson) -> MajikSignatureResult<Self::Signature> {
        MajikSignatureV2::from_json(self, input)
    }

    fn expected_signer_from_key(
        &self,
        input: ProtocolExpectedSignerInput<'_>,
    ) -> MajikSignatureResult<Self::ExpectedSigner> {
        MajikSignatureV2::expected_signer_from_key(self, input.key)
    }

    fn verify(
        &self,
        input: ProtocolVerifyInput<'_, Self::Signature, Self::Signer>,
    ) -> MajikSignatureResult<Self::Verification> {
        MajikSignatureV2::verify(self, input.content, input.signature, input.signer, input.now)
    }

    fn verify_stream(
        &self,
        input: ProtocolVerifyStreamInput<'_, '_, Self::Signature, Self::Signer>,
    ) -> MajikSignatureResult<Self::Verification> {
        MajikSignatureV2::verify_stream(
            self,
            input.reader,
            input.signature,
            input.signer,
            input.now,
            input.streaming,
        )
    }
}
