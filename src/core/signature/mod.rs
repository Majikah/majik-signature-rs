//! Signature primitive adapters, algorithm registry, and structural validation.

pub mod algorithms;
pub mod handler;
pub mod validator;

pub use algorithms::{
    SignatureAlgorithmInfo, SignatureHandlerRegistry, DEFAULT_SIGNATURE_ALGORITHMS,
};
pub use handler::MajikSignatureHandler;
pub use validator::SignatureValidator;
