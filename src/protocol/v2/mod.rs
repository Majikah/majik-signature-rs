//! Public V2 protocol implementation and wire contracts.

pub mod batch;
pub mod embed;
pub mod envelope;
pub mod errors;
pub mod handler;
pub mod mjksmap;
pub mod order;
pub mod session;
pub mod signature;
pub mod types;
pub mod validator;

pub use batch::{
    BatchFileInputV2, BatchSignFailureV2, BatchSignModeV2, BatchSignOptionsV2, BatchSignResultV2,
    BatchStreamingOptionsV2, BatchStreamingProgressV2, BatchStreamingVerifyOptionsV2, BatchVerifyInputV2,
    BatchVerifyOptionsV2, BatchVerifySummaryV2, FileVerifyResultV2, FileVerifyStatusV2,
    MajikSignatureBatchV2, SeparateSignatureV2, StreamingBatchFileInputV2, StreamingBatchVerifyInputV2,
};
pub use embed::{
    EnvelopeInputV2, FileSignatureVerificationV2, FileVerificationV2, MajikSignatureEmbedV2,
    SignFileDetachedV2Result, SignFileV2Options, SignFileV2Result, VerificationKeySourceV2,
    VerifyFileOrderV2Options, VerifyFileRevisionsV2Options, VerifyFileV2Options,
};
pub use envelope::MajikSignatureEnvelopeV2;
pub use order::{find_signature_revision_index, verify_signature_order_v2, VerifySignatureOrderV2Options};
pub use handler::MajikSignatureV2;
pub use mjksmap::{
    MajikSignatureMapV2, MjksMapEntryV2, MjksMapV2EnvelopeEntry, MjksMapV2FindResult,
    MjksMapV2HashPayload, MjksMapV2Input, MjksMapV2JSON, MjksMapV2ResolveResult,
    MjksMapV2ResolveStatus,
};
pub use session::{MajikSignatureSessionV2, SessionFileSignResultV2, SessionVerificationResultV2};
pub use signature::MajikSignatureRecordV2;
pub use types::*;
pub use validator::MajikSignatureValidator;
