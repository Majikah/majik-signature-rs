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

    /// Return the logical protocol version implemented by this handler.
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

    /// Sign an in-memory V2 batch into a MJKSMAP or separate MJKSIG sidecars.
    pub fn sign_batch_detached(
        &self,
        files: &[crate::protocol::v2::batch::BatchFileInputV2],
        key: &MajikKey,
        options: Option<&crate::protocol::v2::batch::BatchSignOptionsV2>,
    ) -> MajikSignatureResult<crate::protocol::v2::batch::BatchSignResultV2> {
        crate::protocol::v2::batch::MajikSignatureBatchV2::sign_batch_detached(files, key, options)
    }

    /// Sign canonical unsigned reader inputs into a V2 detached batch.
    pub fn sign_batch_detached_stream(
        &self,
        files: &mut [crate::protocol::v2::batch::StreamingBatchFileInputV2<'_>],
        key: &MajikKey,
        options: Option<&crate::protocol::v2::batch::BatchSignOptionsV2>,
        streaming: &mut crate::protocol::v2::batch::BatchStreamingOptionsV2<'_>,
    ) -> MajikSignatureResult<crate::protocol::v2::batch::BatchSignResultV2> {
        crate::protocol::v2::batch::MajikSignatureBatchV2::sign_batch_detached_stream(
            files, key, options, streaming,
        )
    }

    /// Verify buffered files against a V2 MJKSMAP.
    pub fn verify_files_from_mjksmap(
        &self,
        map: &crate::protocol::v2::mjksmap::MajikSignatureMapV2,
        files: &[crate::protocol::v2::batch::BatchVerifyInputV2],
        options: Option<&crate::protocol::v2::batch::BatchVerifyOptionsV2>,
    ) -> MajikSignatureResult<Vec<crate::protocol::v2::batch::FileVerifyResultV2>> {
        crate::protocol::v2::batch::MajikSignatureBatchV2::verify_files_from_mjksmap(map, files, options)
    }

    /// Verify canonical unsigned reader inputs against a V2 MJKSMAP.
    pub fn verify_files_from_mjksmap_stream(
        &self,
        map: &crate::protocol::v2::mjksmap::MajikSignatureMapV2,
        files: &mut [crate::protocol::v2::batch::StreamingBatchVerifyInputV2<'_>],
        options: Option<&crate::protocol::v2::batch::BatchStreamingVerifyOptionsV2>,
        streaming: &mut crate::protocol::v2::batch::BatchStreamingOptionsV2<'_>,
    ) -> MajikSignatureResult<Vec<crate::protocol::v2::batch::FileVerifyResultV2>> {
        crate::protocol::v2::batch::MajikSignatureBatchV2::verify_files_from_mjksmap_stream(
            map, files, options, streaming,
        )
    }

    /// Verify a V2 batch using a MajikKey as the independent trust source.
    pub fn verify_files_from_mjksmap_with_key(
        &self,
        map: &crate::protocol::v2::mjksmap::MajikSignatureMapV2,
        files: &[crate::protocol::v2::batch::BatchVerifyInputV2],
        key: &MajikKey,
        options: Option<&crate::protocol::v2::batch::BatchVerifyOptionsV2>,
        algorithms: Option<&[String]>,
    ) -> MajikSignatureResult<Vec<crate::protocol::v2::batch::FileVerifyResultV2>> {
        crate::protocol::v2::batch::MajikSignatureBatchV2::verify_files_from_mjksmap_with_key(
            map, files, key, options, algorithms,
        )
    }

    /// Summarize per-file V2 batch verification outcomes.
    pub fn summarize_batch_verification(
        &self,
        results: &[crate::protocol::v2::batch::FileVerifyResultV2],
    ) -> crate::protocol::v2::batch::BatchVerifySummaryV2 {
        crate::protocol::v2::batch::MajikSignatureBatchV2::summarize_batch_verification(results)
    }

    /// Extract a V2 envelope from a file, migrating a supported legacy V1 envelope on read.
    pub fn extract_envelope(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> MajikSignatureResult<Option<(crate::protocol::v2::types::MultiSigEnvelopeV2JSON, String, String)>>
    {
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

    /// Verify chronological signer order for an embedded V2 file.
    pub fn verify_file_order(
        &self,
        file: &[u8],
        expected_order: &[ExpectedSignerV2],
        options: Option<&crate::protocol::v2::embed::VerifyFileOrderV2Options>,
    ) -> MajikSignatureResult<crate::protocol::v2::types::SignatureOrderResultV2> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::verify_file_order(file, expected_order, options)
    }

    /// Verify chronological signer order for detached V2 evidence.
    pub fn verify_detached_order(
        &self,
        file: &[u8],
        envelope: &crate::protocol::v2::embed::EnvelopeInputV2,
        expected_order: &[ExpectedSignerV2],
        options: Option<&crate::protocol::v2::embed::VerifyFileOrderV2Options>,
    ) -> MajikSignatureResult<crate::protocol::v2::types::SignatureOrderResultV2> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::verify_detached_order(
            file,
            envelope,
            expected_order,
            options,
        )
    }

    /// Verify the latest embedded revision fully and historical revisions by commitment.
    pub fn verify_file_chain(
        &self,
        file: &[u8],
        options: Option<&crate::protocol::v2::embed::VerifyFileV2Options>,
    ) -> MajikSignatureResult<crate::protocol::v2::types::FileChainVerificationV2> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::verify_file_chain(file, options)
    }

    /// Verify the latest detached revision fully and historical revisions by commitment.
    pub fn verify_detached_chain(
        &self,
        file: &[u8],
        envelope: &crate::protocol::v2::embed::EnvelopeInputV2,
        options: Option<&crate::protocol::v2::embed::VerifyFileV2Options>,
    ) -> MajikSignatureResult<crate::protocol::v2::types::FileChainVerificationV2> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::verify_detached_chain(file, envelope, options)
    }

    /// Verify archived bytes against every entry in an embedded revision chain.
    pub fn verify_file_revisions(
        &self,
        final_file: &[u8],
        revisions: &[&[u8]],
        options: Option<&crate::protocol::v2::embed::VerifyFileRevisionsV2Options>,
    ) -> MajikSignatureResult<crate::protocol::v2::types::RevisionSetVerificationV2> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::verify_file_revisions(
            final_file, revisions, options,
        )
    }

    /// Verify archived bytes against every entry in a detached revision chain.
    pub fn verify_detached_revisions(
        &self,
        final_file: &[u8],
        revisions: &[&[u8]],
        envelope: &crate::protocol::v2::embed::EnvelopeInputV2,
        options: Option<&crate::protocol::v2::embed::VerifyFileRevisionsV2Options>,
    ) -> MajikSignatureResult<crate::protocol::v2::types::RevisionSetVerificationV2> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::verify_detached_revisions(
            final_file, revisions, envelope, options,
        )
    }

    /// Verify an embedded file with an independent MajikKey trust source.
    pub fn verify_file_with_key(
        &self,
        file: &[u8],
        key: &MajikKey,
        options: Option<&crate::protocol::v2::embed::VerifyFileV2Options>,
    ) -> MajikSignatureResult<crate::protocol::v2::embed::FileVerificationV2> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::verify_file_with_key(file, key, options)
    }

    /// Verify detached evidence with an independent MajikKey trust source.
    pub fn verify_file_detached_with_key(
        &self,
        file: &[u8],
        envelope: &crate::protocol::v2::embed::EnvelopeInputV2,
        key: &MajikKey,
        options: Option<&crate::protocol::v2::embed::VerifyFileV2Options>,
    ) -> MajikSignatureResult<crate::protocol::v2::embed::FileVerificationV2> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::verify_file_detached_with_key(
            file, envelope, key, options,
        )
    }

    pub fn get_allowlist(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> MajikSignatureResult<Option<Vec<ExpectedSignerV2>>> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::get_allowlist(file, mime_type, force_fallback)
    }

    pub fn get_signatories(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
        filter: Option<crate::protocol::v2::types::SignatoriesFilterV2>,
    ) -> MajikSignatureResult<Option<crate::protocol::v2::types::SignatoriesResultV2>> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::get_signatories(
            file,
            mime_type,
            force_fallback,
            filter,
        )
    }

    pub fn get_issuer(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> MajikSignatureResult<Option<crate::protocol::v2::types::SignatoryInfoV2>> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::get_issuer(file, mime_type, force_fallback)
    }

    pub fn get_envelope_info(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> MajikSignatureResult<Option<crate::protocol::v2::types::EnvelopeInfoV2>> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::get_envelope_info(file, mime_type, force_fallback)
    }

    pub fn is_multi_sig(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> MajikSignatureResult<bool> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::is_multi_sig(file, mime_type, force_fallback)
    }

    pub fn can_sign(
        &self,
        file: &[u8],
        signer: &ExpectedSignerV2,
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> MajikSignatureResult<crate::protocol::v2::types::CanSignResultV2> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::can_sign(file, signer, mime_type, force_fallback)
    }

    pub fn has_signature(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> MajikSignatureResult<bool> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::has_signature(file, mime_type, force_fallback)
    }

    pub fn verify_seal(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> MajikSignatureResult<crate::protocol::v2::types::IntegrityResultV2> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::verify_seal(file, mime_type, force_fallback)
    }

    pub fn get_seal_info(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> MajikSignatureResult<Option<crate::protocol::v2::types::SealInfoV2>> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::get_seal_info(file, mime_type, force_fallback)
    }

    pub fn can_anchor(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> MajikSignatureResult<crate::protocol::v2::types::CanSignResultV2> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::can_anchor(file, mime_type, force_fallback)
    }

    pub fn register_chain_anchor(
        &self,
        file: &[u8],
        anchor: crate::protocol::v2::types::ChainAnchorV2,
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> MajikSignatureResult<(Vec<u8>, String, String)> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::register_chain_anchor(
            file,
            anchor,
            mime_type,
            force_fallback,
        )
    }

    pub fn get_chain_anchors(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> MajikSignatureResult<Vec<crate::protocol::v2::types::ChainAnchorV2>> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::get_chain_anchors(file, mime_type, force_fallback)
    }

    pub fn extract_from(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> MajikSignatureResult<Vec<MajikSignatureRecordV2>> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::extract_from(file, mime_type, force_fallback)
    }

    pub fn strip_from(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> MajikSignatureResult<Vec<u8>> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::strip_from(file, mime_type, force_fallback)
    }

    pub fn list_handlers(&self) -> Vec<String> {
        crate::protocol::v2::embed::MajikSignatureEmbedV2::list_handlers()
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

/// V2 implementation of the shared file and TSA protocol contract.
impl crate::protocol::protocol_handler::ProtocolFileHandler for MajikSignatureV2 {
    type FileSignOptions = crate::protocol::v2::embed::SignFileV2Options;
    type FileSignResult = crate::protocol::v2::embed::SignFileV2Result;
    type FileDetachedSignOptions = crate::protocol::v2::embed::SignFileV2Options;
    type FileDetachedSignResult = crate::protocol::v2::embed::SignFileDetachedV2Result;
    type FileVerifyOptions = crate::protocol::v2::embed::VerifyFileV2Options;
    type FileEnvelope = crate::protocol::v2::embed::EnvelopeInputV2;
    type FileVerification = crate::protocol::v2::embed::FileVerificationV2;
    type Sealer = String;
    type SealOptions = crate::protocol::protocol_handler::ProtocolSealFileOptionsV2;
    type SealResult = (Vec<u8>, crate::protocol::v2::types::MultiSigEnvelopeV2JSON, String, String);
    type TsaRequest = crate::protocol::v2::types::MajikTsaRequestV2;
    type TsaIdentity = crate::protocol::v2::types::TsaIdentityV2;
    type TsaOptions = crate::protocol::v2::types::SignTsaOptionsV2;
    type Timestamp = crate::protocol::v2::types::MajikTimestampV2;

    fn sign_file(
        &self,
        input: crate::protocol::protocol_handler::ProtocolFileSignInput<'_, Self::FileSignOptions>,
    ) -> MajikSignatureResult<Self::FileSignResult> {
        MajikSignatureV2::sign_file(self, input.file, input.key, input.options)
    }

    fn sign_file_detached(
        &self,
        input: crate::protocol::protocol_handler::ProtocolFileDetachedSignInput<
            '_,
            Self::FileDetachedSignOptions,
        >,
    ) -> MajikSignatureResult<Self::FileDetachedSignResult> {
        MajikSignatureV2::sign_file_detached(self, input.file, input.key, input.options)
    }

    fn verify_file(
        &self,
        input: crate::protocol::protocol_handler::ProtocolFileVerifyInput<
            '_,
            Self::Signer,
            Self::FileVerifyOptions,
        >,
    ) -> MajikSignatureResult<Self::FileVerification> {
        let mut options = input.options.cloned().unwrap_or_default();
        let trusted = input.signer.clone();
        let signers = options.expected_signers.get_or_insert_with(Vec::new);
        if !signers.iter().any(|entry| entry.signer_id == trusted.signer_id) {
            signers.push(trusted);
        }
        crate::protocol::v2::embed::MajikSignatureEmbedV2::verify_file(input.file, Some(&options))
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
        let mut options = input.options.cloned().unwrap_or_default();
        let trusted = input.signer.clone();
        let signers = options.expected_signers.get_or_insert_with(Vec::new);
        if !signers.iter().any(|entry| entry.signer_id == trusted.signer_id) {
            signers.push(trusted);
        }
        crate::protocol::v2::embed::MajikSignatureEmbedV2::verify_file_detached(
            input.file,
            &input.envelope,
            Some(&options),
        )
    }

    fn seal_file(
        &self,
        input: crate::protocol::protocol_handler::ProtocolSealFileInput<'_, Self::Sealer, Self::SealOptions>,
    ) -> MajikSignatureResult<Self::SealResult> {
        let options = input.options;
        crate::protocol::v2::embed::MajikSignatureEmbedV2::seal_file(
            input.file,
            input.sealer,
            options.and_then(|value| value.timestamp.as_deref()),
            options.and_then(|value| value.mime_type.as_deref()),
            options.is_some_and(|value| value.force_fallback),
            options.and_then(|value| value.hash_algorithm),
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
        MajikSignatureRecordV2::sign_tsa(input.request, input.key, input.tsa, input.options)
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

static V2_DESCRIPTOR: std::sync::LazyLock<crate::core::implementations::ProtocolImplementationDescriptor> =
    std::sync::LazyLock::new(|| crate::core::implementations::ProtocolImplementationDescriptor {
        version: crate::core::implementations::ProtocolVersion::V2,
        name: "majik-signature-v2".to_string(),
        capabilities: vec![
            crate::core::implementations::ProtocolCapability::SignatureRecords,
            crate::core::implementations::ProtocolCapability::MultiSignatureEnvelope,
        ],
        can_sign: true,
        can_verify: true,
    });
impl crate::core::implementations::ProtocolImplementation for MajikSignatureV2 {
    fn descriptor(&self) -> &crate::core::implementations::ProtocolImplementationDescriptor {
        &V2_DESCRIPTOR
    }
}
