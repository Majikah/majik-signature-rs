//! Version-2 algorithm-agile protocol API.

pub mod signature;
pub mod types;

pub use signature::{
    build_signing_payload_v2, MajikSignatureRecordV2, SignatureAlgorithmInfo,
    SignatureHandlerRegistry, DEFAULT_SIGNATURE_ALGORITHMS,
};
pub use types::{
    ExpectedSignerV2, MajikSignatureCompactV2JSON, MajikSignatureV2JSON,
    SignOptionsV2, SignatureEntry, SignerKeyEntry, VerificationResultV2,
    V2HashAlgorithm,
};
