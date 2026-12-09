//! Public V2 protocol implementation and wire contracts.

pub mod errors;
pub mod handler;
pub mod signature;
pub mod session;
pub mod types;
pub mod validator;

pub use handler::MajikSignatureV2;
pub use signature::MajikSignatureRecordV2;
pub use session::{MajikSignatureSessionV2, SessionVerificationResultV2};
pub use types::*;
pub use validator::MajikSignatureValidator;
