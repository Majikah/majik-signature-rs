//! Version-1 protocol compatibility surface.
//!
//! The V1 implementation remains in its existing modules and is re-exported
//! here without changing its wire model or canonical signing payload.

pub use crate::core::envelope::MajikSignatureEnvelope;
pub use crate::core::mjksmap::MajikSignatureMap;
pub use crate::core::types::{
    MajikSignatureJSON, MajikSignatureCompactJSON, MultiSigEnvelope,
    MajikTimestamp, MajikTsaPayload, MajikTsaRequest, TsaDigest,
    VerificationResult, SignOptions,
};
pub use crate::majik_signature::MajikSignature;
