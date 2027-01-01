//! Signature primitive adapters, algorithm registry, and structural validation.

pub mod algorithms;
pub mod composite;
pub mod handler;
pub mod majik_key_adapter;
pub mod profiles;
pub mod validator;

pub use algorithms::{SignatureAlgorithmInfo, SignatureHandlerRegistry, DEFAULT_SIGNATURE_ALGORITHMS};
pub use composite::build_rfc10073_message_representative;
pub use handler::MajikSignatureHandler;
pub use majik_key_adapter::MajikKeySignatureAdapter;
pub use profiles::{
    SIGNATURE_PROFILE_HYBRID_LIGHT_ALGORITHMS, SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS,
    SIGNATURE_PROFILE_MAXIMUM_PQ_ALGORITHMS, SIGNATURE_PROFILE_PQ_HYBRID_COMPACT_ALGORITHMS,
};
pub use validator::SignatureValidator;
