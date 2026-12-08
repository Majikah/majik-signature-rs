//! Public V1 protocol implementation and wire contracts.
//!
//! The legacy implementation remains the source of truth; these versioned
//! modules provide a stable organization parallel to the TypeScript SDK.

pub mod embed;
pub mod envelope;
pub mod errors;
pub mod handler;
pub mod mjksmap;
pub mod session;
pub mod signature;
pub mod types;
pub mod validator;

pub use handler::MajikSignatureV1;
pub use signature::{MajikSignature, MajikSignatureRecordV1};
pub use types::*;
