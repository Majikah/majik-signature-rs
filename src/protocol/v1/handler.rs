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

    /// Return the logical protocol version implemented by this handler.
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
        MajikSignatureRecordV1::verify_reader_with_options(reader, signature, signer, now, streaming)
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
    /// Sign a file and embed the legacy V1 envelope.
    pub fn sign_file(
        &self,
        file: &[u8],
        key: &MajikKey,
        options: Option<&crate::protocol::v1::embed::SignAndEmbedOptions>,
    ) -> MajikSignatureResult<crate::protocol::v1::embed::SignAndEmbedResult> {
        MajikSignature::sign_file(file, key, options)
    }

    /// Sign a file while keeping the V1 signature envelope detached.
    pub fn sign_file_detached(
        &self,
        file: &[u8],
        key: &MajikKey,
        options: Option<&crate::protocol::v1::embed::SignDetachedOptions>,
    ) -> MajikSignatureResult<crate::protocol::v1::embed::SignDetachedResult> {
        MajikSignature::sign_file_detached(file, key, options)
    }

    /// Verify all V1 embedded signatures using independently supplied public keys.
    pub fn verify_file(
        &self,
        file: &[u8],
        signer: &MajikSignerPublicKeys,
        options: Option<&crate::protocol::v1::embed::VerifyFileOptions>,
    ) -> MajikSignatureResult<Vec<VerificationResult>> {
        MajikSignature::verify_file(file, signer, options)
    }

    /// Verify detached V1 evidence using independently supplied public keys.
    pub fn verify_file_detached(
        &self,
        file: &[u8],
        envelope: crate::protocol::v1::envelope::EnvelopeInput,
        signer: &MajikSignerPublicKeys,
        options: Option<&crate::protocol::v1::embed::VerifyFileOptions>,
    ) -> MajikSignatureResult<Vec<VerificationResult>> {
        MajikSignature::verify_file_detached(file, envelope, signer, options)
    }

    /// Seal an existing embedded V1 envelope.
    pub fn seal_file(
        &self,
        file: &[u8],
        key: &MajikKey,
        mime_type: Option<&str>,
        timestamp: Option<&str>,
    ) -> MajikSignatureResult<crate::protocol::v1::embed::SealResult> {
        crate::protocol::v1::embed::MajikSignatureEmbed::seal(file, key, mime_type, timestamp)
    }

    /// Issue a V1 TSA token for a content or signature-attestation digest.
    pub fn sign_tsa(
        &self,
        request: &crate::protocol::v1::types::MajikTsaRequest,
        key: &MajikKey,
        tsa: crate::protocol::v1::types::MajikTsaIdentity,
        timestamp: Option<&str>,
    ) -> MajikSignatureResult<crate::protocol::v1::types::MajikTimestamp> {
        MajikSignature::sign_tsa(request, key, tsa, timestamp)
    }

    /// Create a detached V1 SignRoom file signature bound to its supplied context.
    pub fn sign_session_file(
        &self,
        file: &[u8],
        key: &MajikKey,
        options: &crate::protocol::v1::types::SessionFileSignOptions,
    ) -> MajikSignatureResult<crate::protocol::v1::types::SessionFileSignResult> {
        MajikSignature::sign_session_file(file, key, options)
    }

    /// Verify detached V1 SignRoom evidence against authoritative contexts and trusted keys.
    pub fn verify_session_file(
        &self,
        file: &[u8],
        envelope: crate::protocol::v1::envelope::EnvelopeInput,
        options: &crate::protocol::v1::types::SessionFileVerifyOptions,
    ) -> MajikSignatureResult<crate::protocol::v1::types::SessionFileVerificationResult> {
        MajikSignature::verify_session_file(file, envelope, options)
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
        MajikSignatureV1::sign_stream(self, input.reader, input.key, input.options, input.streaming)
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

/// V1 implementation of the shared file and TSA protocol contract.
impl crate::protocol::protocol_handler::ProtocolFileHandler for MajikSignatureV1 {
    type FileSignOptions = crate::protocol::v1::embed::SignAndEmbedOptions;
    type FileSignResult = crate::protocol::v1::embed::SignAndEmbedResult;
    type FileDetachedSignOptions = crate::protocol::v1::embed::SignDetachedOptions;
    type FileDetachedSignResult = crate::protocol::v1::embed::SignDetachedResult;
    type FileVerifyOptions = crate::protocol::v1::embed::VerifyFileOptions;
    type FileEnvelope = crate::protocol::v1::envelope::EnvelopeInput;
    type FileVerification = Vec<VerificationResult>;
    type Sealer = MajikKey;
    type SealOptions = crate::protocol::protocol_handler::ProtocolSealFileOptionsV1;
    type SealResult = crate::protocol::v1::embed::SealResult;
    type TsaRequest = crate::protocol::v1::types::MajikTsaRequest;
    type TsaIdentity = crate::protocol::v1::types::MajikTsaIdentity;
    type TsaOptions = crate::protocol::protocol_handler::ProtocolSignTsaOptionsV1;
    type Timestamp = crate::protocol::v1::types::MajikTimestamp;

    fn sign_file(
        &self,
        input: crate::protocol::protocol_handler::ProtocolFileSignInput<'_, Self::FileSignOptions>,
    ) -> MajikSignatureResult<Self::FileSignResult> {
        MajikSignatureV1::sign_file(self, input.file, input.key, input.options)
    }

    fn sign_file_detached(
        &self,
        input: crate::protocol::protocol_handler::ProtocolFileDetachedSignInput<
            '_,
            Self::FileDetachedSignOptions,
        >,
    ) -> MajikSignatureResult<Self::FileDetachedSignResult> {
        MajikSignatureV1::sign_file_detached(self, input.file, input.key, input.options)
    }

    fn verify_file(
        &self,
        input: crate::protocol::protocol_handler::ProtocolFileVerifyInput<
            '_,
            Self::Signer,
            Self::FileVerifyOptions,
        >,
    ) -> MajikSignatureResult<Self::FileVerification> {
        MajikSignatureV1::verify_file(self, input.file, input.signer, input.options)
    }

    fn verify_file_detached(
        &self,
        input: crate::protocol::protocol_handler::ProtocolFileDetachedVerifyInput<
            '_,
            Self::FileEnvelope,
            Self::Signer,
            Self::FileVerifyOptions,
        >,
    ) -> MajikSignatureResult<Self::FileVerification> {
        MajikSignatureV1::verify_file_detached(self, input.file, input.envelope, input.signer, input.options)
    }

    fn seal_file(
        &self,
        input: crate::protocol::protocol_handler::ProtocolSealFileInput<'_, Self::Sealer, Self::SealOptions>,
    ) -> MajikSignatureResult<Self::SealResult> {
        let options = input.options;
        crate::protocol::v1::embed::MajikSignatureEmbed::seal(
            input.file,
            input.sealer,
            options.and_then(|value| value.mime_type.as_deref()),
            options.and_then(|value| value.timestamp.as_deref()),
        )
    }

    fn sign_tsa(
        &self,
        input: crate::protocol::protocol_handler::ProtocolSignTsaInput<
            '_,
            Self::TsaRequest,
            Self::TsaIdentity,
            Self::TsaOptions,
        >,
    ) -> MajikSignatureResult<Self::Timestamp> {
        MajikSignature::sign_tsa(
            input.request,
            input.key,
            input.tsa,
            input.options.and_then(|value| value.timestamp.as_deref()),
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

static V1_DESCRIPTOR: std::sync::LazyLock<crate::core::implementations::ProtocolImplementationDescriptor> =
    std::sync::LazyLock::new(|| crate::core::implementations::ProtocolImplementationDescriptor {
        version: crate::core::implementations::ProtocolVersion::V1,
        name: "majik-signature-v1".to_string(),
        capabilities: vec![crate::core::implementations::ProtocolCapability::SignatureRecords],
        can_sign: true,
        can_verify: true,
    });
impl crate::core::implementations::ProtocolImplementation for MajikSignatureV1 {
    fn descriptor(&self) -> &crate::core::implementations::ProtocolImplementationDescriptor {
        &V1_DESCRIPTOR
    }
}
