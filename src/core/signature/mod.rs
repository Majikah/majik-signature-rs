//! Signature primitive adapters, algorithm registry, and structural validation.

pub mod algorithms;
pub mod handler;
pub mod profiles;
pub mod validator;

pub use algorithms::{SignatureAlgorithmInfo, SignatureHandlerRegistry, DEFAULT_SIGNATURE_ALGORITHMS};
pub use handler::MajikSignatureHandler;
pub use profiles::{
    SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS,
    SIGNATURE_PROFILE_HYBRID_LIGHT_ALGORITHMS,
    SIGNATURE_PROFILE_PQ_HYBRID_COMPACT_ALGORITHMS,
    SIGNATURE_PROFILE_MAXIMUM_PQ_ALGORITHMS,
};
pub use validator::SignatureValidator;
